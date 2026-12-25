package github

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

const maxTokens = 10_000 // of a GraphQL document: gh's take a few hundred

// instead names the REST call for what gh does with a mutation that is not on the list.
var instead = map[string]string{
	"addComment":         "gh api repos/<upstream>/issues/<number>/comments -f body=…, on a pull request of its own",
	"updateIssueComment": "gh api -X PATCH repos/<upstream>/issues/comments/<id> -f body=…",
	"deleteIssueComment": "gh api -X DELETE repos/<upstream>/issues/comments/<id>",
}

// GitHub's reader and this one can disagree on where a comment or a string ends, and so on what is only text: the words
// below count wherever they are.
var (
	writes = regexp.MustCompile(`(mutation|subscription)([^A-Za-z0-9_]|$)`) // not mutationType
	hides  = regexp.MustCompile("[#\\\\]|\"\"\"")                           // a comment, an escaped character, a text of several lines
)

// judgeGraph lets queries through, since the bot reads only what is public, and one mutation: createPullRequest, alone, from
// a branch of this sandbox to an upstream.
func (g *rules) judgeGraph(body []byte) (string, error) {
	all, err := fields(body, "query", "variables", "operationName")
	if err != nil {
		return "", err
	}
	document := text(all["query"])
	if document == "" {
		return "", errors.New("this GraphQL request has no document")
	}
	if strings.Contains(document, "tempCloneToken") {
		return "", errors.New("tempCloneToken is a login: none enters the sandbox")
	}
	parsed, wrong := parser.ParseQueryWithTokenLimit(&ast.Source{Input: document}, maxTokens)
	if wrong != nil || parsed == nil { // not in the message: it can quote the document
		return "", errors.New("this GraphQL document cannot be read, or is too long")
	}
	if len(parsed.Operations) != 1 {
		return "", errors.New("a GraphQL document holds one operation here")
	}
	op := parsed.Operations[0]
	asks := string(op.Operation) + " " + roots(op.SelectionSet)
	if name := all["operationName"]; len(name) > 0 && name.Kind() != 'n' && text(name) != op.Name {
		return asks, errors.New("operationName is not the name of the document's operation")
	}
	found := len(writes.FindAllString(document, -1))
	switch op.Operation {
	case ast.Query:
		if found > 0 {
			return asks, errors.New("a query does not hold the words mutation and subscription here: put a text that does in a variable")
		}
		return asks, nil
	case ast.Mutation:
		if found > 1 || hides.MatchString(document) {
			return asks, errors.New("a mutation has no comment, no text with a \\ or between three quotes, and not the word mutation twice: put the texts in variables")
		}
	default:
		return asks, errors.New("only queries and one mutation, createPullRequest, pass here")
	}
	var one *ast.Field
	if len(op.SelectionSet) == 1 {
		one, _ = op.SelectionSet[0].(*ast.Field)
	}
	if one == nil {
		return asks, errors.New("a mutation is alone in its document here, and not in a fragment")
	}
	if one.Name != "createPullRequest" {
		if rest := instead[one.Name]; rest != "" {
			return asks, fmt.Errorf("%s does not pass here, use the REST API: %s", one.Name, rest)
		}
		return asks, fmt.Errorf("no other mutation than createPullRequest passes here. %w", errWrite)
	}
	return asks, g.judgePull(one, all["variables"])
}

// roots names the fields at the root of a document: not its own name, which its sender chooses.
func roots(set ast.SelectionSet) string {
	var names []string
	for _, s := range set {
		name := "a fragment"
		if f, ok := s.(*ast.Field); ok {
			name = f.Name
		}
		if len(names) == 10 {
			names = append(names, "more")
			break
		}
		names = append(names, name[:min(len(name), 40)])
	}
	return strings.Join(names, ", ")
}

func (g *rules) judgePull(f *ast.Field, variables jsontext.Value) error {
	vars := map[string]any{}
	if len(variables) > 0 && variables.Kind() != 'n' {
		if json.Unmarshal(variables, &vars) != nil { // GitHub may also read a string that holds JSON
			return errors.New("the variables of a GraphQL request are one JSON object")
		}
	}
	if len(f.Arguments) != 1 || f.Arguments[0].Name != "input" {
		return errors.New("createPullRequest has one argument, input")
	}
	value, ok := valueOf(f.Arguments[0].Value, vars)
	input, is := value.(map[string]any)
	if !ok || !is {
		return errors.New("the input of createPullRequest cannot be read: give each variable it names")
	}
	for name := range input {
		if !slices.Contains([]string{"clientMutationId", "repositoryId", "baseRefName", "headRefName", "headRepositoryId", "title", "body", "draft", "maintainerCanModify"}, name) {
			return fmt.Errorf("this sandbox does not send %q in createPullRequest", name[:min(len(name), 40)])
		}
	}
	id, _ := input["repositoryId"].(string)
	if id == "" || !slices.ContainsFunc(g.Upstreams, func(r Repo) bool { return r.ID == id }) {
		return errors.New("this sandbox opens pull requests only on the upstreams of its config")
	}
	head, _ := input["headRefName"].(string)
	if from := input["headRepositoryId"]; from != nil {
		if !slices.ContainsFunc(g.Forks, func(r Repo) bool { return r.ID == from }) {
			return g.errHead()
		}
		if g.ownBranch(head) {
			return nil
		}
	}
	if !g.ownHead(head) {
		return g.errHead()
	}
	return nil
}

// valueOf gives what a value of the document stands for, or false where GitHub could read another one.
func valueOf(v *ast.Value, vars map[string]any) (any, bool) {
	switch {
	case v == nil:
		return nil, false
	case v.Kind == ast.Variable:
		value, ok := vars[v.Raw] // without a default, which is written elsewhere in the document
		return value, ok
	case v.Kind == ast.StringValue, v.Kind == ast.BlockValue:
		return v.Raw, true
	case v.Kind == ast.BooleanValue:
		return v.Raw == "true", true
	case v.Kind == ast.NullValue:
		return nil, true
	case v.Kind == ast.ObjectValue:
		all := map[string]any{}
		for _, child := range v.Children {
			value, ok := valueOf(child.Value, vars)
			if _, twice := all[child.Name]; twice || !ok {
				return nil, false
			}
			all[child.Name] = value
		}
		return all, true
	}
	return nil, false
}
