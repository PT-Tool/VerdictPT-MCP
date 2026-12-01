package claudecode

import (
	"context"
	"embed"
	"fmt"

	"pentagi/pkg/config"
	"pentagi/pkg/providers/anthropic"
	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/providers/provider"
	"pentagi/pkg/templates"

	"github.com/sirupsen/logrus"
	"github.com/vxcontrol/langchaingo/llms"
	"github.com/vxcontrol/langchaingo/llms/streaming"
)

//go:embed config.yml
var configFS embed.FS

// ClaudeCodeAgentModel is the default model when a role has no model in
// config.yml. It matches the Anthropic provider's default.
const ClaudeCodeAgentModel = "claude-sonnet-4-6"

var _ provider.Provider = (*claudeCodeProvider)(nil)

// BuildProviderConfig builds a ProviderConfig from raw YAML/JSON data, with
// the same defaults as the Anthropic provider. Temperature / max_tokens in
// the config are honoured only where the config is read (model selection,
// price info): the `claude` binary takes no temperature flag, so Claude Code
// controls sampling — a known limitation, see README.md.
func BuildProviderConfig(configData []byte) (*pconfig.ProviderConfig, error) {
	defaultOptions := []llms.CallOption{
		llms.WithModel(ClaudeCodeAgentModel),
		llms.WithTemperature(1.0),
		llms.WithN(1),
		llms.WithMaxTokens(4000),
	}

	providerConfig, err := pconfig.LoadConfigData(configData, defaultOptions)
	if err != nil {
		return nil, err
	}

	return providerConfig, nil
}

// DefaultProviderConfig loads the bundled config.yml.
func DefaultProviderConfig() (*pconfig.ProviderConfig, error) {
	configData, err := configFS.ReadFile("config.yml")
	if err != nil {
		return nil, err
	}

	return BuildProviderConfig(configData)
}

// DefaultModels returns the Claude model catalogue. The models are the same
// ones the Anthropic provider serves, so the catalogue is shared rather than
// copied: a model added to the Anthropic catalogue is available here too.
func DefaultModels() (pconfig.ModelsConfig, error) {
	return anthropic.DefaultModels()
}

// Configured reports whether the `claude` binary can be located: an explicit
// CLAUDE_CODE_BINARY path, or `claude` on PATH. The saved subscription login
// is deliberately NOT checked here — a binary may be present before the user
// logs in. Auth is resolved once at provider construction (resolveAuth in
// auth.go) and re-checked before every spawn: the operator's ACTIVE session
// only — the saved login on the host, the scoped Claude-only credentials
// file in a container. A second token (CLAUDE_CODE_OAUTH_TOKEN) and a
// credentials file carrying other services' logins are both refused.
// Nothing in this package reads a token value, and nothing in it asks for
// or stores a credential of any kind.
func Configured(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return findClaude(cfg.ClaudeCodeBinary) != ""
}

type claudeCodeProvider struct {
	cfg            *config.Config
	models         pconfig.ModelsConfig
	providerName   provider.ProviderName
	providerConfig *pconfig.ProviderConfig
	binary         string
	workDir        string
	// promptArg is the CLAUDE_CODE_PROMPT_ARG switch, validated in New:
	// "" or "stdin" (default, no prompt argument) or "-" (explicit stdin
	// marker). See runOptions.PromptArg.
	promptArg string
	// auth is the auth posture resolved once in New (resolveAuth): whether
	// the backend runs in a container and which HOME the child sees. It is
	// re-validated before every spawn, so a credentials file mounted after
	// construction is still refused if it carries other services' logins.
	auth *authConfig
	// sem bounds concurrent `claude` spawns process-wide for this provider
	// instance (there is one instance per backend). Claude subscription plan
	// limits are sized for one person, so the default is 1; raise only via
	// CLAUDE_CODE_MAX_CONCURRENT on your own box.
	sem chan struct{}
}

// New constructs the provider. It fails cleanly when the binary is missing
// so a flow cannot be created against a provider that can never run; the
// registry's Enabled gate (Configured) normally prevents this.
func New(
	cfg *config.Config,
	providerName provider.ProviderName,
	providerConfig *pconfig.ProviderConfig,
) (provider.Provider, error) {
	binary := findClaude(cfg.ClaudeCodeBinary)
	if binary == "" {
		return nil, fmt.Errorf("%w (set CLAUDE_CODE_BINARY or put claude on PATH)", ErrClaudeNotFound)
	}

	models, err := DefaultModels()
	if err != nil {
		return nil, err
	}

	maxConcurrent := cfg.ClaudeCodeMaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}

	// The prompt-arg switch is validated once, here, so a typo fails at
	// provider construction instead of mid-flow. Anything but "" / "stdin"
	// / "-" is rejected rather than silently falling back to argv: a long
	// prompt on argv would truncate at the OS command-line cap.
	promptArg := cfg.ClaudeCodePromptArg
	switch promptArg {
	case "", "stdin", "-":
	default:
		return nil, fmt.Errorf("invalid CLAUDE_CODE_PROMPT_ARG %q: use \"stdin\" (default) or \"-\"", promptArg)
	}

	// Auth is resolved once, here: a second token or a multi-service
	// credentials file in a container fails provider construction, so a
	// flow can never be created against a provider that would leak the
	// operator's other logins.
	auth, err := resolveAuth()
	if err != nil {
		return nil, err
	}

	return &claudeCodeProvider{
		cfg:            cfg,
		models:         models,
		providerName:   providerName,
		providerConfig: providerConfig,
		binary:         binary,
		workDir:        cfg.ClaudeCodeWorkDir,
		promptArg:      promptArg,
		auth:           auth,
		sem:            make(chan struct{}, maxConcurrent),
	}, nil
}

func (p *claudeCodeProvider) Type() provider.ProviderType {
	return provider.ProviderClaudeCode
}

func (p *claudeCodeProvider) Name() provider.ProviderName {
	return p.providerName
}

func (p *claudeCodeProvider) GetRawConfig() []byte {
	return p.providerConfig.GetRawConfig()
}

func (p *claudeCodeProvider) GetProviderConfig() *pconfig.ProviderConfig {
	return p.providerConfig
}

func (p *claudeCodeProvider) GetPriceInfo(opt pconfig.ProviderOptionsType) *pconfig.PriceInfo {
	return p.providerConfig.GetPriceInfoForType(opt)
}

func (p *claudeCodeProvider) GetModels() pconfig.ModelsConfig {
	return p.models
}

func (p *claudeCodeProvider) Model(opt pconfig.ProviderOptionsType) string {
	model := ClaudeCodeAgentModel
	opts := llms.CallOptions{Model: &model}
	for _, option := range p.providerConfig.GetOptionsForType(opt) {
		option(&opts)
	}

	return opts.GetModel()
}

func (p *claudeCodeProvider) ModelWithPrefix(opt pconfig.ProviderOptionsType) string {
	// Claude Code provider doesn't need prefix support (passthrough mode).
	return p.Model(opt)
}

// GetUsage converts a GenerationInfo map (built by generationInfo below)
// into CallUsage. The token counts use the standard keys pconfig.Fill
// reads; total_cost_usd lands in CostOutput. pconfig.CallUsage.UpdateCost
// — called by updateMsgChainUsage — leaves an already-set cost alone, so
// the Claude Code estimate is preserved and never recomputed from the
// configured price table. On a subscription that cost is an estimate, not
// a bill.
func (p *claudeCodeProvider) GetUsage(info map[string]any) pconfig.CallUsage {
	return pconfig.NewCallUsage(info)
}

// GetToolCallIDTemplate returns the ID pattern for tool calls minted by
// this provider. Unlike the other providers it performs NO live probe: a
// probe would spawn a `claude` run, and the template is a constant of this
// provider, not something to detect from the model.
func (p *claudeCodeProvider) GetToolCallIDTemplate(ctx context.Context, prompter templates.Prompter) (string, error) {
	return ClaudeToolCallIDTemplate, nil
}

// Preflight verifies the provider can actually run: binary present and the
// user signed in with their own subscription. It runs one tiny read-only
// probe (pong) through runOnce. A missing login fails with
// ErrClaudeNotLoggedIn — log in and try again. There is no fallback. Call
// it from the settings test path before saving a claude-code provider, and
// in the dry-run plan's preflight probe.
func (p *claudeCodeProvider) Preflight(ctx context.Context) error {
	_, err := p.runOnce(ctx, pconfig.OptionsTypeSimple, "Reply with exactly the word: pong", "", nil)
	return err
}

// roleTools returns the --tools allow-list for the role. Every role is
// served: pentester, coder, installer and primary agent reach PentAGI's
// Docker terminal/file tools (and the primary agent its delegations)
// through envelopes — see envelopeSpecs. The failover provider
// (LLM_FALLBACK_PROVIDER) is still there for provider failures, not for
// refused roles: there are no refused roles anymore.
func (p *claudeCodeProvider) roleTools(opt pconfig.ProviderOptionsType) []string {
	return toolsForRole(opt)
}

// runOnce is the single choke point for every spawn: role gate, concurrency
// bound, spawn, streaming, and usage logging.
func (p *claudeCodeProvider) runOnce(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	prompt string,
	modelOverride string,
	streamCb streaming.Callback,
) (*RunResult, error) {
	// Bound concurrent spawns: a subscription's plan limits are sized for
	// one person, and PentAGI runs concurrent flows. Waiting here is
	// preferable to a burst of plan-limit errors.
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	model := modelOverride
	if model == "" {
		model = p.Model(opt)
	}

	// In a container the credentials file is re-validated before every
	// spawn: a whole multi-service file mounted after construction is
	// still refused, not silently used.
	if p.auth != nil && p.auth.inContainer {
		if err := validateScopedCredentials(p.auth.homeDir); err != nil {
			return nil, err
		}
	}

	result, err := runClaude(ctx, prompt, runOptions{
		Binary:    p.binary,
		WorkDir:   p.workDir,
		Model:     model,
		Tools:     p.roleTools(opt),
		Timeout:   timeoutForRole(opt),
		PromptArg: p.promptArg,
		Auth:      p.auth,
		OnText: func(text string) {
			streamingChunk(streamCb, ctx, text)
		},
	})
	if err != nil {
		return nil, err
	}
	streamingDone(streamCb, ctx)

	logrus.WithContext(ctx).WithFields(logrus.Fields{
		"provider":     p.Type(),
		"agent":        opt,
		"model":        model,
		"session_id":   result.SessionID,
		"duration_ms":  result.Duration.Milliseconds(),
		"cost_usd_est": result.CostUSD,
		"input_tokens": result.Usage.InputTokens,
		"output_tokens": result.Usage.OutputTokens,
		"tools_used":   result.ToolsUsed,
	}).Debug("claude-code run completed (cost is an estimate on a subscription, not a bill)")

	return result, nil
}

// generationInfo builds the map GetUsage reads, from one run's result.
func generationInfo(r *RunResult) map[string]any {
	return map[string]any{
		"PromptTokens":                  r.Usage.InputTokens,
		"CompletionTokens":              r.Usage.OutputTokens,
		"CacheReadInputTokens":          r.Usage.CacheReadInputTokens,
		"CacheCreationInputTokens":      r.Usage.CacheCreationInputTokens,
		"UpstreamInferenceCompletionsCost": r.CostUSD,
		"ClaudeCodeSessionID":           r.SessionID,
		"ClaudeCodeDurationMs":          r.Duration.Milliseconds(),
		"ClaudeCodeCostEstimated":       true,
		"ClaudeCodeToolsUsed":           r.ToolsUsed,
	}
}

// Call runs a single prompt (simple chains: title, reflector, summarizer).
// No envelope is expected: the caller wants text. The provider interface
// returns text only, so a Call run's cost cannot be returned to the caller
// — but runOnce still logs it (cost_usd_est, session_id) for every run,
// and CallEx/CallWithTools carry it in GenerationInfo (see generationInfo).
func (p *claudeCodeProvider) Call(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	prompt string,
) (string, error) {
	result, err := p.runOnce(ctx, opt, prompt, "", nil)
	if err != nil {
		return "", err
	}
	return result.Text, nil
}

// CallEx runs a message chain and returns its text as a ContentResponse.
func (p *claudeCodeProvider) CallEx(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	result, err := p.runOnce(ctx, opt, renderChainPrompt(chain), "", streamCb)
	if err != nil {
		return nil, err
	}
	return &llms.ContentResponse{
		Choices: []*llms.ContentChoice{
			{
				Content:        result.Text,
				StopReason:     "end_turn",
				GenerationInfo: generationInfo(result),
			},
		},
	}, nil
}

// CallWithTools runs a message chain and converts the agent's envelope into
// the llms.ToolCall performAgentChain expects — the same path another
// provider's function call takes, so the existing executor handlers run
// unchanged: terminal/file envelopes execute inside the flow's Docker
// container, agent envelopes run Go sub-chains, and result/barrier
// envelopes (report_result, subtask_list, subtask_patch, ...) store and
// stop the chain. The llms.Tool list is used only to pick which envelopes
// the agent may print; PentAGI tools are never passed to `claude` as
// tools. If the agent prints no envelope, the response carries text only
// and the chain's Reflector asks for a tool call, exactly as for another
// provider.
//
// Cost: the run's total_cost_usd rides in GenerationInfo (see
// generationInfo) — performAgentChain records it via updateMsgChainUsage
// and performSimpleChain via CreateMsgChain, both through GetUsage, and
// UpdateCost preserves the provider-set cost instead of recomputing it
// from the price table. On a subscription that cost is an estimate, never
// a bill.
func (p *claudeCodeProvider) CallWithTools(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	tools []llms.Tool,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	return p.callWithTools(ctx, opt, chain, tools, streamCb, "")
}

func (p *claudeCodeProvider) callWithTools(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	tools []llms.Tool,
	streamCb streaming.Callback,
	modelOverride string,
) (*llms.ContentResponse, error) {
	specs := callableEnvelopes(tools)
	finish := expectedEnvelope(tools)
	prompt := renderChainPrompt(chain) + envelopeInstructions(specs, finish)

	result, err := p.runOnce(ctx, opt, prompt, modelOverride, streamCb)
	if err != nil {
		return nil, err
	}

	content := result.Text
	choice := &llms.ContentChoice{
		Content:        content,
		StopReason:     "end_turn",
		GenerationInfo: generationInfo(result),
	}

	if len(specs) > 0 {
		spec, payload, stripped, err := extractEnvelope(result.Text, specs)
		if err != nil {
			return nil, fmt.Errorf("claude-code envelope error (session %s): %w", result.SessionID, err)
		}
		if payload != nil {
			if err := spec.validate(payload); err != nil {
				return nil, fmt.Errorf("claude-code envelope validation failed (session %s): %w", result.SessionID, err)
			}
			// One spawn returns one tool call; performAgentChain executes
			// it (terminal/file in the container, agent delegations as
			// sub-chains, result/barrier handlers to finish) and the next
			// iteration feeds the result back to Claude as a tool result.
			choice.ToolCalls = []llms.ToolCall{toToolCall(spec, payload)}
			choice.StopReason = "tool_use"
			choice.Content = stripped
		}
	}

	return &llms.ContentResponse{Choices: []*llms.ContentChoice{choice}}, nil
}

// CallWithExtraOptions is CallWithTools honouring a per-call model override
// from the extra options, if one is present.
func (p *claudeCodeProvider) CallWithExtraOptions(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	tools []llms.Tool,
	streamCb streaming.Callback,
	extra ...llms.CallOption,
) (*llms.ContentResponse, error) {
	var callOptions llms.CallOptions
	for _, option := range extra {
		option(&callOptions)
	}
	return p.callWithTools(ctx, opt, chain, tools, streamCb, callOptions.GetModel())
}
