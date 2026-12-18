# FACTORY.md: team FPTUS

How our factory is built, why, what it costs, and how it catches bad work. Another team
should be able to stand it up from this file and `mandates/` alone.

> Status: draft written before the submitted run. Sections marked **TO MEASURE** are filled
> from the practice runs (15-19 Dec) and the submitted run.

## 1. The idea in one paragraph

One strong cloud model coordinates, three builders on a second cloud model write the code,
and an independent reviewer on a third model, on the machine that runs the checks, checks
every handoff. The seats talk only in the Band room, so every assignment, rejection and fix
is in the room log. The builders run on three different machines and each works in its own
clone of a shared Git remote, so a handoff is always a pushed commit. Heavy commands (test
suites, container builds) can be pushed to a small compute grid made of the team's
machines, and the result is posted back in the room.

We started with open-weights models on the team's GPUs as builders and measured them in
practice; section 7 says what they cost and why the submitted run uses a cloud model for the
builders instead.

## 2. Seats

| Seat | Owns | Harness | Model | Runs on |
|---|---|---|---|---|
| coordinator | plan, split, dispatch, accept, final report | Claude Code | `claude-opus-5-5` (effort high) | Windows PC |
| builder | implement one scoped work item at a time, commit, hand off | Antigravity CLI (`agy acp`) | `gemini-4-hydrogen` (effort high) | Windows PC |
| builder-2 | the same, on another machine | Antigravity CLI (`agy acp`) | `gemini-4-hydrogen` (effort high) | Dell Windows machine |
| builder-3 | the same, on another machine | Antigravity CLI (`agy acp`) | `gemini-4-hydrogen` (effort high) | MacBook Air |
| reviewer | independent check of every handoff, accept or reject with evidence | Claude Code | `claude-sonnet-5-5` (effort high) | MacBook Air, which runs Docker and the event checks |

All models are cloud models; no seat generates on the machine's GPU.

Mandates: [`mandates/coordinator.md`](mandates/coordinator.md),
[`mandates/builder.md`](mandates/builder.md), [`mandates/builder-2.md`](mandates/builder-2.md),
[`mandates/builder-3.md`](mandates/builder-3.md), [`mandates/reviewer.md`](mandates/reviewer.md).
The builders share one mandate text; only the header lines (`Harness:`, `Model:`, `Effort:`,
`Provider:`) carry the seat's name. The coordinator gives them work items that touch
different files, so three builders work at once.

Three model families, on purpose: the reviewer (Claude Sonnet) did not write the code it
checks and does not share the builders' model (Gemini), so it is less likely to share their
blind spots; the coordinator (Claude Opus) plans and accepts.

### Machines

| Machine | Hardware | Seats | Grid role |
|---|---|---|---|
| Windows PC | i5-14600KF, 48 GB RAM, RTX 5060 Ti 16 GB | coordinator, builder | grid master |
| MacBook Air | Apple M5, 10 cores, 32 GB unified memory | reviewer, builder-3 | worker tagged `test-runner`; runs Docker 29.9.2, the builders' test suites and the event checks |
| Dell Windows machine | **TO MEASURE** | builder-2 | none |

Builders may send long test suites to the worker that carries the user tag `test-runner`:
`oxideswarm submit --require-tag test-runner --workspace <name> --sync . --wait --command ...`
copies only the changed files into a persistent workspace and runs the suite there.

The Mac holds that tag because it is the one machine where the harness and Docker run
natively. A grid task confined by `--isolation fs` is refused by Docker (`permission
denied` on `docker.sock`), so the Mac's worker runs with `--isolation off` and the
`test-runner` tag, set by a script its owner runs (`Mac-Test-Runner-FPTUS.zip`, which also
restores the sandbox). Tested on 17 Dec: `harness run --track toy --stage 1`, sent from the
PC with `--require-tag test-runner`, built the image on the Mac, started the service and ran
the suite in 3.5 s. Any enrolled machine can then run commands with the Mac user's rights,
so only the team's own machines are enrolled.

## 3. Setup, step by step

1. **Band Desktop**: create the seats above, each with its own seat identity, and add all
   of them to one room. Check that an `@handle` message reaches every seat and that each
   replies. Every machine sets "Human approval wait" to deny after 5 minutes, so a
   permission request nobody answers is refused and the seat works around it instead of
   stalling the factory. Raise "Stop idle agents after" above its 600 s default, so a seat
   waiting for a long review is not stopped.
   - Claude Code seats link their mandate with "Choose instructions file" from the seat's own
     clone, with nothing typed beside it. They use the machine's Claude login; no global
     `CLAUDE.md` exists on those machines and each seat works in a fresh clone, so no project
     memory carries over. Without the UI:
     `band agent create --name reviewer --handle reviewer --cwd <clone> --transport claude-code-cli --spawn-command claude --runtime-model sonnet --runtime-effort high --git-author-name reviewer --instructions-file <clone>/mandates/reviewer.md`.
   - Antigravity seats: one `agy` sign-in with a Google account on the machine, then
     `band agent create --name builder --handle builder --cwd <clone> --transport acp --spawn-command <path to agy> --spawn-arg acp --runtime-model gemini-4-hydrogen --acp-options '{"thought_level":"high"}' --runtime-approval approve-all --git-author-name builder`.
     Band cannot pass owner instructions to an ACP runtime, so the installer copies the
     mandate into the clone's `.agents/rules/` with `trigger: always_on` (Antigravity rereads
     it before every turn) and lists that folder in `.git/info/exclude`, so it is never
     committed.
   - Set `--git-author-name` for every seat: without it Band commits under the account
     owner's Git name, whatever the clone's own Git configuration says.
   Our per-machine installers (`May-Antigravity` for Windows, `May-Mac` for the Mac) do all of
   this and can be re-run; a step that is done is skipped.
2. **Result repository**: the seats run on three machines, so the result repository is a
   shared Git remote (a GitHub repository of the team's organization) and each seat has its
   own clone, configured with that seat's Git name and email. Seats pull before they start
   an item and push before they hand off; a handoff names a pushed commit hash. A
   `.gitattributes` keeps LF line endings, so files written on Windows still run inside
   Linux containers.
3. **Compute grid (optional, see 4.3)**: OxideSwarm 0.4.11 (open source,
   <https://github.com/DuongNAD/OxideSwarm>). One machine runs the master
   (`oxideswarm master --p2p`); the others join from a kit made with
   `oxideswarm usb create --machines N`. The kit installs a per-user worker, joins over an
   encrypted peer-to-peer link (relay when needed, so machines in different places work
   without port forwarding), and each machine is approved with a 6-digit pairing code. A
   tray icon on Windows shows whether the worker runs and lets its owner switch it off.
4. **Before the submitted run**: a new room; every seat started and answering; saved or
   shared memory of every seat empty (Claude Code project memory and any global
   `CLAUDE.md` / `AGENTS.md` cleared or moved into `mandates/`); fresh clones; the
   coordinator started in the result repository's folder; nothing else using the machines'
   CPU, memory or Antigravity quota during the run.

## 4. Design choices and what they cost

### 4.1 Cloud models for every seat, three families

Planning and judging a whole specification is where a weak model loses the most, so the
coordinator and the reviewer were always cloud models. The builders started as local
open-weights models and moved to a cloud model after the practice runs (section 7): on our
hardware a local builder spent most of its time on start-up text and Band's tooling, and a
stalled local model stalls the whole stage, which no human may restart in a dark-factory run.
Cost: cloud tokens for every seat (Claude seats in `usage.json`, Antigravity seats in
section 6) instead of electricity; in return three builders can work at once and none of them
competes with the checks for the GPU or CPU.

### 4.2 The reviewer is a different model, on the machine that runs the checks

The reviewer is the factory's quality gate: a weak or like-minded reviewer accepts work that
misses an edge case of the specification, and the stage then fails the hidden checks. It runs
Claude Sonnet, a different model from the coordinator and from the builders. It builds and
runs the committed revision from a clean checkout on the Mac, where Docker and the event
harness run natively; it never reuses a builder's workspace or results.

### 4.3 The compute grid is a tool, never a channel

OxideSwarm only runs commands. It does not assign work and it does not carry handoffs:
every assignment, result and rejection is a room message, so the room log and the Git
history stay the whole record. A seat that runs something on the grid posts the command,
the machine it ran on, the exit code and the tail of the output in the room.
OxideSwarm's own planning features (plan files, leases, its verify gate and circuit
breaker) are not used in the run, because its circuit breaker waits for a human, and in a
dark-factory run no seat may wait for a human.

### 4.4 No human in the loop

The task the human dispatches for each stage is the only human input. No seat asks the
human anything after dispatch. A seat that is blocked reports the blocker to the
coordinator, and the coordinator records it with its evidence as the stage outcome.

## 5. How the factory catches bad work

- Every work item is handed off with the full task and requirements pasted in, the
  committed revision, and the commands that prove it.
- The reviewer rebuilds and runs that revision itself and rejects with the failing command
  and its output. The fix comes back through the room as a new revision.
- The coordinator accepts a work item only after the reviewer accepted it, and closes a
  stage only after the reviewer ran the full check of that stage on the final revision.
- Each stage folder is checked against all earlier stages' checks too, so a change that
  breaks earlier behaviour is rejected.
- When a builder goes silent, the coordinator gives its item to another builder (toy
  practice, 18 Dec: builder-2's machine went offline and its item was reassigned).
- A bad result we caught: **TO MEASURE** (filled from the practice runs).

## 6. Measured time and spend

| Run | Stages reached | Delivery time | Claude tokens | Antigravity seats |
|---|---|---|---|---|
| toy practice, 17-18 Dec (local builders) | **TO MEASURE** | | | |
| submitted run | **TO MEASURE** | | from `usage.json` | **TO MEASURE** |

`usage.json` covers the Claude Code seats only. The Antigravity seats are reported here:
model, wall time per work item, and turns, from the room log.

## 7. What we tried and dropped

- **Local open-weights builders** (17-18 Dec toy practice). `builder` ran Qwen4-35B-A3B
  (IQ3_XXS GGUF, llama.cpp `llama-server` b13364) on the PC's RTX 5060 Ti 16 GB, and
  `builder-2` ran Ornith-1.5-9B (Q4_K_M) on a laptop RTX 4060 8 GB, both through OpenCode.
  What we measured:
  - A seat's start-up text (OpenCode's system prompt and tools, Band's instructions, the
    mandate) took 22.9k tokens, so a 32k context left about 10k for the work. We moved to a
    q8 KV cache to fit a larger context.
  - At 64k context with llama.cpp's default four parallel slots, the PC's model spilled about
    1 GB out of VRAM into shared memory and stalled for 16 minutes on one 23k-token prompt.
    At 48k with one slot it read a 30k-token prompt in 14 s and reused its prompt cache on the
    next turn (0.4 s); the builder then finished a toy work item in about 6 minutes and the
    reviewer accepted it the first time.
  - The 9B model settled messages with Band's no-reply tool, so the room never saw its
    answer, even after the mandate required a reply; we had to switch that tool off in
    OpenCode (`"tools": {"jam-runtime_jam_no_reply": false}`).
  - Both local builders spent minutes finding out how to read a task from Band's work board
    instead of the handoff message; the coordinator's handoffs must carry the full
    requirements.
  - The 9B laptop never started its item in the practice run.
  The Antigravity builder in the same run answered in 25 s and had its item pushed and
  accepted in 10 minutes. For the submitted run every builder uses that model.
- **Ollama** for the local models: heavier to install on teammates' machines than
  llama.cpp; replaced by `llama-server` before the local builders were dropped.
- **A local 9B model as reviewer**: too weak a gate for whole-specification review.
- **A local model for the reviewer on the Mac** (Qwen4-35B-A3B in MLX): the Mac runs the
  checks, and a model generating there competes with the service under test for CPU and
  memory, so checks could fail on timing alone.
- **Installing models through the compute grid**: the worker's sandbox may only write to the
  laptop's system drive, which had 7.3 GB free; the laptop's owner ran the install script
  instead.
- **TO MEASURE**: anything else that failed in practice.
