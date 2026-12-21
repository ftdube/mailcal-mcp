package tools

import (
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type definition struct {
	name, title, description string
	schema                   string
	run                      func(*Server) handlerFunc
}

// The input schemas carry only the arguments of BRD §11.2; ranges are
// clamped in code, against the policy's limits, rather than validated.
var definitions = []definition{
	{
		name:        "list_mail",
		title:       "List mail",
		description: "List inbox messages from the last days, newest first, across the configured accounts. Each item shows an id for read_mail, the time, the sender's name and domain, subject, snippet, unread state and attachment count. Messages withheld by policy appear only as counts per category.",
		schema: `{"type":"object","additionalProperties":false,"properties":{
"account":{"type":"string","description":"all (default), outlook or gmail"},
"days":{"type":"integer","description":"How many days back to look (default 7)"},
"query":{"type":"string","description":"Provider search syntax, at most 200 characters"},
"unread_only":{"type":"boolean","description":"Only unread messages (default false)"},
"limit":{"type":"integer","description":"Most messages to return (default 25)"}}}`,
		run: func(s *Server) handlerFunc { return s.listMail },
	},
	{
		name:        "read_mail",
		title:       "Read mail",
		description: "Read one inbox message by the id list_mail gave, with its body as plain text.",
		schema: `{"type":"object","additionalProperties":false,"required":["id"],"properties":{
"id":{"type":"string","description":"outlook:<id> or gmail:<id>"}}}`,
		run: func(s *Server) handlerFunc { return s.readMail },
	},
	{
		name:        "agenda",
		title:       "Agenda",
		description: "List calendar events from the start of today minus days_back to the end of today plus days_ahead, earliest first. Events withheld by policy show as busy.",
		schema: `{"type":"object","additionalProperties":false,"properties":{
"days_ahead":{"type":"integer","description":"Days after today (default 7)"},
"days_back":{"type":"integer","description":"Days before today (default 0)"}}}`,
		run: func(s *Server) handlerFunc { return s.agenda },
	},
}

// Names returns the tool names, in definition order.
func Names() []string {
	names := make([]string, len(definitions))
	for i, d := range definitions {
		names[i] = d.name
	}
	return names
}

func (d definition) tool() *mcp.Tool {
	return &mcp.Tool{
		Name:        d.name,
		Title:       d.title,
		Description: d.description,
		InputSchema: json.RawMessage(d.schema),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(true)},
	}
}
