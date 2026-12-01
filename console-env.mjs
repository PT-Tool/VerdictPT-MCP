// console-env.mjs — environment hygiene for the headless consoles the pipeline
// runs (Claude Code, OpenCode, Command Code). Variables that select an API key,
// token or cloud source are removed from the child environment, so each console
// runs on the login saved on this machine. Names only: no value is ever read,
// printed or logged.

/** Variables that select an API key, token or cloud source for a console. */
export const BILLING_ENV_VARS = [
  // Claude Code
  "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
  "ANTHROPIC_BASE_URL", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_BASE_URL",
  "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
  // Command Code (its env key takes precedence over the saved login)
  "COMMAND_CODE_API_KEY",
  // OpenCode and provider keys it can pick up from the environment
  "OPENAI_API_KEY", "OPENAI_BASE_URL", "GROQ_API_KEY", "OPENROUTER_API_KEY",
  "DEEPSEEK_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY",
  "XAI_API_KEY", "ZHIPU_API_KEY", "ZAI_API_KEY", "NVIDIA_API_KEY",
];

/** A copy of env with every such variable removed. The input is not changed. */
export function childEnv(env = process.env) {
  const out = { ...env };
  for (const k of BILLING_ENV_VARS) delete out[k];
  return out;
}
