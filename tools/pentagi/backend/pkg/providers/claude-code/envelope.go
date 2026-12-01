package claudecode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/templates"
	"pentagi/pkg/tools"

	"github.com/vxcontrol/langchaingo/llms"
)

// ClaudeToolCallIDTemplate is the tool-call ID pattern for calls minted by
// this provider. It is the same template the Anthropic provider uses
// ("toolu_{r:24:b}"), so IDs minted here are indistinguishable from the ones
// another provider mints, and templates.GenerateFromPattern expands it.
const ClaudeToolCallIDTemplate = "toolu_{r:24:b}"

// toolsForRole maps a PentAGI agent role (pconfig.ProviderOptionsType) to the
// strict Claude `--tools` allow-list for that role, per DESIGN-SPEC-PENTAGI
// §4. Every role is served: the pentester, coder, installer and primary
// agent reach PentAGI's Docker terminal/file tools (and the primary agent
// its sub-agent delegation tools) through envelopes — see envelopeSpecs.
// Claude's own Bash/Write/Edit are never in any list: they would run on the
// host, bypassing the container, pgvector logging, the anonymizer, and
// tool-call limits. The Go backend executes every envelope call inside the
// flow's Docker container instead.
//
// NOTE: the reporter chain maps to OptionsTypeSimple (agentByChain in
// agent_for_chain.go), so "simple" is the reporter's allow-list.
func toolsForRole(opt pconfig.ProviderOptionsType) []string {
	switch opt {
	case pconfig.OptionsTypeSimple, // reporter, summarizer
		pconfig.OptionsTypeGenerator,
		pconfig.OptionsTypeRefiner,
		pconfig.OptionsTypeEnricher,
		pconfig.OptionsTypeAdviser,
		pconfig.OptionsTypeReflector,
		pconfig.OptionsTypeSimpleJSON,
		pconfig.OptionsTypePrimaryAgent:
		return []string{"Read", "Glob", "Grep"}
	case pconfig.OptionsTypeSearcher:
		return []string{"Read", "WebFetch", "WebSearch", "Glob", "Grep"}
	case pconfig.OptionsTypeAssistant,
		pconfig.OptionsTypeCoder,
		pconfig.OptionsTypeInstaller,
		pconfig.OptionsTypePentester:
		return []string{"Read", "Glob", "Grep", "WebFetch", "WebSearch"}
	default:
		return []string{"Read", "Glob", "Grep"}
	}
}

// timeoutForRole is the per-role kill deadline for one `claude` spawn.
// PentAGI's terminal timeout (up to 3 hours) does not transfer to Claude:
// a terminal command runs in its own chain step, outside the spawn that
// asked for it, so the spawn only has to reason and print one envelope.
// The flow's iteration/tool-call caps (100 general, 20 limited) are the
// outer bound, and a timed-out spawn returns a retryable error for the
// chain to decide on. claude-run.mjs' 5-minute default is too short for a
// Searcher run.
func timeoutForRole(opt pconfig.ProviderOptionsType) time.Duration {
	switch opt {
	case pconfig.OptionsTypeSearcher,
		pconfig.OptionsTypePentester:
		return 30 * time.Minute
	case pconfig.OptionsTypeSimple,
		pconfig.OptionsTypeGenerator,
		pconfig.OptionsTypeRefiner:
		return 10 * time.Minute
	case pconfig.OptionsTypePrimaryAgent,
		pconfig.OptionsTypeCoder:
		return 15 * time.Minute
	case pconfig.OptionsTypeInstaller:
		return 10 * time.Minute
	default:
		return 5 * time.Minute
	}
}

// envelopeKind says what happens when the backend receives the envelope:
// the Go backend executes it (environment or agent tool) and the result
// comes back to Claude as a tool result on the next chain iteration, or it
// is the run's final answer (result or barrier) and the chain stops there.
type envelopeKind int

const (
	// envelopeKindEnvironment: terminal/file — executed by the Go backend
	// inside the flow's Docker container; the result returns next turn.
	envelopeKindEnvironment envelopeKind = iota
	// envelopeKindAgent: a PentAGI sub-agent delegation (coder, pentester,
	// maintenance, advice, memorist, search) — executed by the Go backend
	// as a sub-chain; the result returns next turn.
	envelopeKindAgent
	// envelopeKindResult: a *_result tool — the chain's barrier handler
	// stores it and the chain stops.
	envelopeKindResult
	// envelopeKindBarrier: done/ask — the chain stops (or waits for input).
	envelopeKindBarrier
)

// envelopeSpec describes one envelope kind: the PentAGI tool it feeds, the
// marker the agent prints, and how its JSON is validated. The JSON is
// validated against the same tools.* struct the executor handler unmarshals
// (performers.go, terminal.go) — so an envelope that passes here is one the
// existing handler accepts, and the Go backend, not the agent, owns the
// execution and the write that follow.
type envelopeSpec struct {
	// ToolName is the PentAGI tool the envelope becomes (e.g. terminal).
	ToolName string
	// Marker is the envelope tag, e.g. "pentagi-terminal".
	Marker string
	// Kind decides what the chain does with the tool call: execute it and
	// continue (environment/agent) or store it and stop (result/barrier).
	Kind envelopeKind
	// Example is the JSON shape shown to the agent in the prompt, matching
	// the tool's argument struct field for field.
	Example string
	// validate decodes and validates the envelope JSON.
	validate func(json.RawMessage) error
}

// envelopeSpecs maps PentAGI tool names to their envelope. Three families:
//
//   - Environment tools (terminal, file): the agent's only way to run a
//     command or touch a file. The backend executes them inside the flow's
//     Docker container (tools/terminal.go: ExecCommand runs in the primary
//     container, cwd defaults to /work; file reads/writes go through the
//     same container). Nothing ever executes on the host: Claude's own
//     Bash/Write/Edit are not in any --tools list, and the envelope JSON
//     carries no shell of its own — it is data the backend hands to the
//     container.
//
//   - Agent tools (coder, pentester, maintenance, advice, memorist,
//     search): sub-agent delegations. The backend runs them as Go sub-chains
//     (the same handlers another provider's function calls take), and the
//     sub-chain's result returns as a tool result on the next iteration.
//     This is what makes the primary agent work: its executor offers no
//     terminal/file tools, only delegation plus done.
//
//   - Result/barrier tools (*_result, done, ask): the run's final answer.
//     The first StoreAgentResult tool wins, else the first Barrier tool
//     (see expectedEnvelope).
//
// Tools with no spec (browser, web_search, search_in_memory, store_*,
// graphiti_search, get_flow_status, flow-management tools) are not
// offered to Claude through envelopes: the browser needs the scraper
// service and screenshots, the vector-store tools need the store, and the
// flow-management tools belong to the assistant only. Claude covers web
// research with its own WebFetch/WebSearch, and terminal curl for raw
// HTTP. Adding a new tool later is one entry here plus its validator.
func envelopeSpecs() map[string]*envelopeSpec {
	resultExample := `{"success": true, "result": "<fully detailed write-up>", "message": "<1-2 sentence recap>"}`
	return map[string]*envelopeSpec{
		// --- environment: executed in the flow's Docker container ---
		tools.TerminalToolName: {
			ToolName: tools.TerminalToolName, Marker: "pentagi-terminal",
			Kind:    envelopeKindEnvironment,
			Example: `{"input": "nmap -sV 10.0.0.5", "cwd": "/work", "detach": false, "timeout": 120, "message": "Scanning the target service."}`,
			validate: validateTerminal,
		},
		tools.FileToolName: {
			ToolName: tools.FileToolName, Marker: "pentagi-file",
			Kind:    envelopeKindEnvironment,
			Example: `{"action": "read_file", "path": "/work/exploit.py", "message": "Reading the exploit script."}`,
			validate: validateFile,
		},
		// --- agent delegations: run as Go sub-chains ---
		tools.AdviceToolName: {
			ToolName: tools.AdviceToolName, Marker: "pentagi-advice",
			Kind:    envelopeKindAgent,
			Example: `{"question": "<detailed question for the mentor, in English>", "message": "Asking the mentor about the exploit approach."}`,
			validate: validateQuestionMessage,
		},
		tools.CoderToolName: {
			ToolName: tools.CoderToolName, Marker: "pentagi-coder",
			Kind:    envelopeKindAgent,
			Example: `{"question": "<task for the developer, in English>", "message": "Asking the developer to write the exploit."}`,
			validate: validateQuestionMessage,
		},
		tools.MaintenanceToolName: {
			ToolName: tools.MaintenanceToolName, Marker: "pentagi-maintenance",
			Kind:    envelopeKindAgent,
			Example: `{"question": "<task for DevOps, in English>", "message": "Asking DevOps to install the tool."}`,
			validate: validateQuestionMessage,
		},
		tools.MemoristToolName: {
			ToolName: tools.MemoristToolName, Marker: "pentagi-memorist",
			Kind:    envelopeKindAgent,
			Example: `{"question": "<question about past work, in English>", "message": "Asking the archivist what was tried before."}`,
			validate: validateQuestionMessage,
		},
		tools.PentesterToolName: {
			ToolName: tools.PentesterToolName, Marker: "pentagi-pentester",
			Kind:    envelopeKindAgent,
			Example: `{"question": "<task for the pentester, in English>", "message": "Asking the pentester to probe the service."}`,
			validate: validateQuestionMessage,
		},
		tools.SearchToolName: {
			ToolName: tools.SearchToolName, Marker: "pentagi-search",
			Kind:    envelopeKindAgent,
			Example: `{"question": "<research question, in English>", "message": "Asking the researcher team for exploit references."}`,
			validate: validateQuestionMessage,
		},
		// --- result / barrier: the run's final answer ---
		tools.ReportResultToolName: {
			ToolName: tools.ReportResultToolName, Marker: "pentagi-report",
			Kind:    envelopeKindResult,
			Example: resultExample,
			validate: validateTaskResult,
		},
		tools.SubtaskListToolName: {
			ToolName: tools.SubtaskListToolName, Marker: "pentagi-subtasks",
			Kind:    envelopeKindResult,
			Example: `{"subtasks": [{"title": "<short title>", "description": "<full instructions>"}], "message": "Plan ready."}`,
			validate: validateSubtaskList,
		},
		tools.SubtaskPatchToolName: {
			ToolName: tools.SubtaskPatchToolName, Marker: "pentagi-subtask-patch",
			Kind:    envelopeKindResult,
			Example: `{"operations": [{"op": "add", "title": "<title>", "description": "<instructions>"}], "message": "Added a subtask."}`,
			validate: validateSubtaskPatch,
		},
		tools.SearchResultToolName: {
			ToolName: tools.SearchResultToolName, Marker: "pentagi-result",
			Kind:    envelopeKindResult,
			Example: `{"result": "<fully detailed write-up>", "message": "<1-2 sentence recap>"}`,
			validate: validateResultMessage,
		},
		tools.EnricherResultToolName: {
			ToolName: tools.EnricherResultToolName, Marker: "pentagi-result",
			Kind:    envelopeKindResult,
			Example: `{"result": "<fully detailed write-up>", "message": "<1-2 sentence recap>"}`,
			validate: validateResultMessage,
		},
		tools.MemoristResultToolName: {
			ToolName: tools.MemoristResultToolName, Marker: "pentagi-result",
			Kind:    envelopeKindResult,
			Example: `{"result": "<fully detailed write-up>", "message": "<1-2 sentence recap>"}`,
			validate: validateResultMessage,
		},
		tools.CodeResultToolName: {
			ToolName: tools.CodeResultToolName, Marker: "pentagi-result",
			Kind:    envelopeKindResult,
			Example: `{"result": "<fully detailed write-up>", "message": "<1-2 sentence recap>"}`,
			validate: validateResultMessage,
		},
		tools.HackResultToolName: {
			ToolName: tools.HackResultToolName, Marker: "pentagi-result",
			Kind:    envelopeKindResult,
			Example: resultExample,
			validate: validateResultMessage,
		},
		tools.MaintenanceResultToolName: {
			ToolName: tools.MaintenanceResultToolName, Marker: "pentagi-result",
			Kind:    envelopeKindResult,
			Example: resultExample,
			validate: validateResultMessage,
		},
		tools.FinalyToolName: {
			ToolName: tools.FinalyToolName, Marker: "pentagi-done",
			Kind:    envelopeKindBarrier,
			Example: resultExample,
			validate: validateDone,
		},
		tools.AskUserToolName: {
			ToolName: tools.AskUserToolName, Marker: "pentagi-ask",
			Kind:    envelopeKindBarrier,
			Example: `{"message": "<your question>"}`,
			validate: validateAskUser,
		},
	}
}

// expectedEnvelope picks the envelope that finishes the run, from the tools
// the executor offers the chain. The first StoreAgentResult tool wins (that
// is the barrier the chain is waiting on — report_result, subtask_list,
// subtask_patch, search_result, ...); if there is none, the first Barrier
// tool (done/ask) wins. It returns nil for plain-text runs with no result
// tool, e.g. a simple chain. Environment and agent envelopes are not
// "expected" in this sense: they are calls the agent may make along the
// way, listed by callableEnvelopes.
func expectedEnvelope(toolsList []llms.Tool) *envelopeSpec {
	specs := envelopeSpecs()
	var barrier *envelopeSpec
	for _, t := range toolsList {
		if t.Function == nil {
			continue
		}
		name := t.Function.Name
		spec, ok := specs[name]
		if !ok {
			continue
		}
		switch tools.GetToolType(name) {
		case tools.StoreAgentResultToolType:
			return spec
		case tools.BarrierToolType:
			if barrier == nil {
				barrier = spec
			}
		}
	}
	return barrier
}

// callableEnvelopes returns every envelope the agent may print in this run,
// in the order the executor offers the tools: environment and agent calls
// first, the finishing result/barrier envelope last. A tool with no spec
// (browser, web_search, vector-store tools, flow-management tools) is
// simply not offered — Claude cannot call it. The caller passes this list
// to envelopeInstructions and extractEnvelope.
func callableEnvelopes(toolsList []llms.Tool) []*envelopeSpec {
	specs := envelopeSpecs()
	seen := make(map[string]struct{}, len(toolsList))
	var out []*envelopeSpec
	for _, t := range toolsList {
		if t.Function == nil {
			continue
		}
		name := t.Function.Name
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		if spec, ok := specs[name]; ok {
			out = append(out, spec)
		}
	}
	return out
}

// envelopeInstructions tells the agent, in the prompt, how to call PentAGI
// tools: print exactly one envelope per run. An environment or agent
// envelope is executed by the Go backend and its result comes back as a
// tool result on the next chain iteration; the finishing (result/barrier)
// envelope ends the chain. The backend parses, validates, and executes;
// the agent writes no files and runs no commands itself.
//
// Claude's own Read/Glob/Grep/WebFetch/WebSearch read the backend's working
// directory (where the `claude` binary runs), not the sandbox container:
// everything inside the container — commands, file reads/writes/edits —
// goes through the pentagi-terminal / pentagi-file envelopes.
func envelopeInstructions(specs []*envelopeSpec, finish *envelopeSpec) string {
	if len(specs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n## Output contract (mandatory)\n")
	b.WriteString("You do not run commands or write files yourself. To act, print exactly ONE envelope per run, as JSON, and nothing else inside an envelope. " +
		"The backend executes it and sends the result back to you as a tool result, then you continue in the next turn.\n")
	for _, spec := range specs {
		if spec == finish {
			continue
		}
		switch spec.Kind {
		case envelopeKindEnvironment:
			b.WriteString("\nTo run a command or read/write/edit a file inside the sandbox container, print:\n\n")
		case envelopeKindAgent:
			b.WriteString("\nTo delegate to a PentAGI team member, print:\n\n")
		default:
			b.WriteString("\nTo call " + spec.ToolName + ", print:\n\n")
		}
		b.WriteString("<<" + spec.Marker + ` version="1">` + "\n" + spec.Example + "\n</" + spec.Marker + ">\n")
	}
	if finish != nil {
		b.WriteString("\nWhen the work is done, print your final result exactly once, instead of a call envelope:\n\n")
		b.WriteString("<<" + finish.Marker + ` version="1">` + "\n" + finish.Example + "\n</" + finish.Marker + ">\n")
	}
	b.WriteString("\nRules: one envelope only per run; the JSON must be a single object matching the " +
		"named tool's fields (success is required in a result — state explicitly whether the objective was reached); " +
		"a finding without evidence must not be reported — omit it instead of inventing evidence; " +
		"never print a command or file path outside an envelope expecting it to run; " +
		"everything outside the envelope is treated as working notes, not the result.")
	return b.String()
}

// extractEnvelope pulls the single envelope out of the agent's text, from
// any of the allowed specs. It returns the matched spec, the raw JSON
// payload, and the text with the envelope block replaced by a short marker
// (so the msg chain does not store raw JSON as agent prose). Zero envelopes
// is not an error — the caller then returns a plain-text response and the
// chain's Reflector asks for a tool call, exactly as it does for another
// provider that returns no tool call. More than one envelope — of any kind
// — is an error: it is ambiguous which one is the call.
func extractEnvelope(text string, specs []*envelopeSpec) (*envelopeSpec, json.RawMessage, string, error) {
	if len(specs) == 0 {
		return nil, nil, text, nil
	}
	var found *envelopeSpec
	var foundOpen string
	total := 0
	for _, spec := range specs {
		open := "<<" + spec.Marker + ` version="1">`
		count := strings.Count(text, open)
		total += count
		if count > 0 && found == nil {
			found = spec
			foundOpen = open
		}
	}
	if total == 0 {
		return nil, nil, text, nil
	}
	if total > 1 {
		return nil, nil, text, fmt.Errorf("expected exactly one envelope, found %d", total)
	}
	open := foundOpen
	closeTag := "</" + found.Marker + ">"
	start := strings.Index(text, open) + len(open)
	end := strings.Index(text[start:], closeTag)
	if end < 0 {
		return nil, nil, text, fmt.Errorf("unclosed <%s> envelope", found.Marker)
	}
	payload := bytes.TrimSpace([]byte(text[start : start+end]))
	if len(payload) == 0 || payload[0] != '{' {
		return nil, nil, text, fmt.Errorf("<%s> envelope does not contain a JSON object", found.Marker)
	}
	if !json.Valid(payload) {
		return nil, nil, text, fmt.Errorf("<%s> envelope contains invalid JSON", found.Marker)
	}
	stripped := text[:strings.Index(text, open)] +
		"[pentagi envelope: " + found.ToolName + " parsed by backend]" +
		text[start+end+len(closeTag):]
	return found, json.RawMessage(payload), strings.TrimSpace(stripped), nil
}

// toToolCall converts a validated envelope payload into the llms.ToolCall
// performAgentChain expects. The executor then runs the existing barrier
// handler for that tool (ReportResult, SubtaskList, SubtaskPatch, ...) with
// the payload as arguments — the same path another provider's function call
// takes. The ID is minted from the same template the Anthropic provider
// declares, via templates.GenerateFromPattern.
func toToolCall(spec *envelopeSpec, payload json.RawMessage) llms.ToolCall {
	return llms.ToolCall{
		ID:   templates.GenerateFromPattern(ClaudeToolCallIDTemplate, spec.ToolName),
		Type: "function",
		FunctionCall: &llms.FunctionCall{
			Name:      spec.ToolName,
			Arguments: string(payload),
		},
	}
}

// renderChainPrompt flattens a langchaingo message chain into the single
// text prompt one `claude -p` spawn takes. A headless spawn is one fresh
// session: prior tool calls and their results arrive as text, not as
// structured history. That is the deliberate trade-off of one spawn per
// chain iteration (the same as Shannon's runPiPrompt seam).
func renderChainPrompt(chain []llms.MessageContent) string {
	var b strings.Builder
	for _, msg := range chain {
		var role string
		switch msg.Role {
		case llms.ChatMessageTypeSystem:
			role = "System"
		case llms.ChatMessageTypeHuman:
			role = "User"
		case llms.ChatMessageTypeAI:
			role = "Assistant"
		case llms.ChatMessageTypeTool:
			role = "Tool result"
		default:
			role = string(msg.Role)
		}
		b.WriteString("## " + role + "\n")
		for _, part := range msg.Parts {
			switch p := part.(type) {
			case llms.TextContent:
				b.WriteString(p.Text)
				b.WriteString("\n")
			case llms.ToolCall:
				if p.FunctionCall != nil {
					b.WriteString("[tool call: " + p.FunctionCall.Name + "(" + p.FunctionCall.Arguments + ")]\n")
				}
			case llms.ToolCallResponse:
				b.WriteString("[tool " + p.Name + " returned]\n" + p.Content + "\n")
			}
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

// --- envelope validators ---
// Each mirrors what the executor handler does with the same payload
// (performers.go: json.Unmarshal + Validate), plus the structural gates the
// envelope adds: a result with an empty write-up, or a missing success flag,
// never reaches storage.

func validateTaskResult(payload json.RawMessage) error {
	var r tools.TaskResult
	if err := json.Unmarshal(payload, &r); err != nil {
		return fmt.Errorf("report_result envelope: %w", err)
	}
	if err := r.Validate(); err != nil {
		return fmt.Errorf("report_result envelope: %w", err)
	}
	if strings.TrimSpace(r.Result) == "" {
		return fmt.Errorf("report_result envelope: result is required")
	}
	if strings.TrimSpace(r.Message) == "" {
		return fmt.Errorf("report_result envelope: message is required")
	}
	return nil
}

func validateSubtaskList(payload json.RawMessage) error {
	var l tools.SubtaskList
	if err := json.Unmarshal(payload, &l); err != nil {
		return fmt.Errorf("subtask_list envelope: %w", err)
	}
	// Mirror decodeGeneratorSubtaskList (performers.go): a missing subtasks
	// array is a failure, not an empty plan.
	if l.Subtasks == nil {
		return fmt.Errorf("subtask_list envelope: subtasks array is missing")
	}
	if len(l.Subtasks) == 0 {
		return fmt.Errorf("subtask_list envelope: subtasks array is empty")
	}
	for i, s := range l.Subtasks {
		if strings.TrimSpace(s.Title) == "" || strings.TrimSpace(s.Description) == "" {
			return fmt.Errorf("subtask_list envelope: subtask %d requires title and description", i)
		}
	}
	return nil
}

func validateSubtaskPatch(payload json.RawMessage) error {
	var p tools.SubtaskPatch
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("subtask_patch envelope: %w", err)
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("subtask_patch envelope: %w", err)
	}
	return nil
}

// validateResultMessage covers the result-only structs (search_result,
// enricher_result, memorist_result, code_result, hack_result,
// maintenance_result): Result + Message, both required, non-empty.
func validateResultMessage(payload json.RawMessage) error {
	var r struct {
		Result  string `json:"result"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(payload, &r); err != nil {
		return fmt.Errorf("result envelope: %w", err)
	}
	if strings.TrimSpace(r.Result) == "" {
		return fmt.Errorf("result envelope: result is required")
	}
	if strings.TrimSpace(r.Message) == "" {
		return fmt.Errorf("result envelope: message is required")
	}
	return nil
}

func validateDone(payload json.RawMessage) error {
	var d tools.Done
	if err := json.Unmarshal(payload, &d); err != nil {
		return fmt.Errorf("done envelope: %w", err)
	}
	if err := d.Validate(); err != nil {
		return fmt.Errorf("done envelope: %w", err)
	}
	if strings.TrimSpace(d.Result) == "" {
		return fmt.Errorf("done envelope: result is required")
	}
	return nil
}

func validateAskUser(payload json.RawMessage) error {
	var a tools.AskUser
	if err := json.Unmarshal(payload, &a); err != nil {
		return fmt.Errorf("ask envelope: %w", err)
	}
	if strings.TrimSpace(a.Message) == "" {
		return fmt.Errorf("ask envelope: message is required")
	}
	return nil
}

// validateTerminal mirrors the terminal handler (terminal.go: Handle):
// the command runs inside the flow's Docker container, cwd defaults to
// /work when empty, and the timeout is normalised/clamped by the handler
// (0/negative → server default, above 3h → server default). The envelope
// therefore only has to prove the call is well-formed: a command and the
// engagement-log message. An empty command would exec an empty shell line
// in the container and burn a chain iteration for nothing.
func validateTerminal(payload json.RawMessage) error {
	var a tools.TerminalAction
	if err := json.Unmarshal(payload, &a); err != nil {
		return fmt.Errorf("terminal envelope: %w", err)
	}
	if strings.TrimSpace(a.Input) == "" {
		return fmt.Errorf("terminal envelope: input (command) is required")
	}
	if strings.TrimSpace(a.Message) == "" {
		return fmt.Errorf("terminal envelope: message is required")
	}
	return nil
}

// validateFile mirrors the file handler (terminal.go: Handle): an omitted
// action is inferred by the handler (diff → edit, content → write, else
// read), so an empty action is accepted here exactly as the handler
// accepts it; a present action must be one of the three. A write needs
// content and an edit needs a diff — otherwise the handler would write an
// empty file or apply an empty patch. Path and message are always required.
func validateFile(payload json.RawMessage) error {
	var a tools.FileAction
	if err := json.Unmarshal(payload, &a); err != nil {
		return fmt.Errorf("file envelope: %w", err)
	}
	switch a.Action {
	case "", tools.ReadFile, tools.WriteFile, tools.EditFile:
	default:
		return fmt.Errorf("file envelope: unknown action %q: expected one of %s, %s or %s",
			a.Action, tools.ReadFile, tools.WriteFile, tools.EditFile)
	}
	if strings.TrimSpace(a.Path.String()) == "" {
		return fmt.Errorf("file envelope: path is required")
	}
	if strings.TrimSpace(a.Message) == "" {
		return fmt.Errorf("file envelope: message is required")
	}
	if a.Action == tools.WriteFile && a.Content == "" {
		return fmt.Errorf("file envelope: write_file requires content")
	}
	if a.Action == tools.EditFile && strings.TrimSpace(a.Diff.String()) == "" {
		return fmt.Errorf("file envelope: edit_file requires diff")
	}
	return nil
}

// validateQuestionMessage covers the agent-delegation envelopes (advice,
// coder, maintenance, memorist, pentester, search): each action struct is
// a question plus the engagement-log message, both required. The handler
// unmarshals into the same struct, so an envelope that passes here is one
// the sub-chain accepts.
func validateQuestionMessage(payload json.RawMessage) error {
	var a struct {
		Question string `json:"question"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal(payload, &a); err != nil {
		return fmt.Errorf("delegation envelope: %w", err)
	}
	if strings.TrimSpace(a.Question) == "" {
		return fmt.Errorf("delegation envelope: question is required")
	}
	if strings.TrimSpace(a.Message) == "" {
		return fmt.Errorf("delegation envelope: message is required")
	}
	return nil
}
