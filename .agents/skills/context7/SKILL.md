---
name: context7
category: docs
description: Fetch current documentation and code examples of a library, framework, SDK or CLI with the ctx7 command, instead of relying on memory. Use when writing or debugging code that depends on a library API, configuring a tool, or migrating between versions. Replaces the Context7 MCP server.
agents: [claude, codex, opencode, gemini]
---

# Library documentation with ctx7 (no MCP server)

Run `ctx7` if it is installed, otherwise `npx ctx7`.

| Need | Command |
|---|---|
| Ask a question across libraries | `ctx7 search "how do I stream a response?"` |
| Narrow to known libraries (up to four) | `ctx7 search "question" --library Next.js --library /openai/openai-node` |
| A specific version | `ctx7 search "question" --library Next.js --library-version 15.4.0` |
| Find a library ID | `ctx7 library nextjs "app router"` |
| Documentation of one library on a topic | `ctx7 docs /vercel/next.js "middleware"` |

## Rules

- Ask a precise question with the library named: the answer is shorter and more relevant.
- Check the version used by the project (lockfile, manifest) and pass it when it matters.
- Do not use it for general programming concepts or for code that does not depend on a library.
- Without a key the service has rate limits; a personal key goes in the `CONTEXT7_API_KEY` variable, never in a file of the repository.
