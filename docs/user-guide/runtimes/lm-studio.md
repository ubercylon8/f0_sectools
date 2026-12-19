# Runtime: LM Studio

[LM Studio](https://lmstudio.ai) (≥ **0.3.17**) is the turnkey option: it loads
your local model, acts as an MCP client, and provides the chat UI — all in one
desktop app. It speaks **stdio** MCP, so our servers plug in with no proxy.

Prerequisite: finish [getting started](../getting-started.md).

## Setup

1. **Load a tool-calling model** in LM Studio (Qwen3, GPT-OSS, or Gemma 4).
   Confirm the model card lists tool use.

2. **Add the servers** — edit `~/.lmstudio/mcp.json` (in-app: right sidebar →
   **Program → Install → Edit mcp.json**). Use the absolute `uv` path (LM
   Studio's process won't have it on `PATH`):

   ```json
   {
     "mcpServers": {
       "f0-defender": {
         "command": "/home/jimx/.local/bin/uv",
         "args": ["run", "--directory", "/home/jimx/F0RT1KA/sec-tools", "f0-defender-mcp"]
       },
       "f0-entra": {
         "command": "/home/jimx/.local/bin/uv",
         "args": ["run", "--directory", "/home/jimx/F0RT1KA/sec-tools", "f0-entra-mcp"]
       }
     }
   }
   ```

   Save — LM Studio auto-reloads and starts the servers. (A copy lives at
   [`examples/mcp/mcp.json`](../../../examples/mcp/mcp.json).)

3. **Skills/personas** — LM Studio has **no skill system**. Paste
   [`prompts/f0-sectools-system-prompt.md`](../../../prompts/f0-sectools-system-prompt.md)
   as the **system prompt**. It carries the same operating principles and is
   **persona-switchable** ("switch to CISO mode", "as a threat hunter…").

## Use it

By default LM Studio **asks you to confirm each tool call** — which fits the
read-only, human-in-the-loop posture. Try:

- "What's our Microsoft Secure Score?"  → `get_secure_score`
- "List the high-severity Defender incidents." → `list_incidents`
- "As a CISO, give me a posture summary." → secure score + incidents, exec-framed

## Running behind a hosted model

This guide assumes a model loaded locally in LM Studio; leave
`F0_MODEL_BOUNDARY` unset for that. If you ever drive these servers from LM
Studio with a model hosted by a provider, set `F0_MODEL_BOUNDARY=cloud` for
every f0 server, so each server logs every tool result locally before
returning it and refuses every gated write. Read
[running behind a hosted model](../../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
first; the data leaves the host on purpose in this mode.

On Linux and macOS, the form that always works is to set the variable in
each server's own command, with `/usr/bin/env`, in `~/.lmstudio/mcp.json`:

```json
"f0-defender": {
  "command": "/usr/bin/env",
  "args": ["F0_MODEL_BOUNDARY=cloud", "/home/you/.local/bin/uv", "run", "--directory", "/home/you/sec-tools", "f0-defender-mcp"]
}
```

Whether LM Studio honours a per-server `env` key in this file has not been
verified for this guide, so this guide does not use one. The variable must be
in the server's process environment; it has no effect inside a
`.env.<platform>` file.

The system prompt you pasted from `prompts/f0-sectools-system-prompt.md` says
"You run on the operator's own infrastructure with a local model; privacy is
the point." That is false with a hosted model. Replace that sentence in the
pasted prompt so the model does not repeat the claim. See the security model's
[identity text](../../explanation/security-model.md#the-agents-identity-text) note.

## Notes

- LM Studio also exposes an OpenAI-compatible server (Developer tab, default
  `http://localhost:1234/v1`) — point the [eval harness](../getting-started.md#optional-measure-your-models-tool-calling-reliability)
  at it to score the loaded model.
- First tool call may be slightly slow while `uv` resolves; subsequent calls are
  fast.
