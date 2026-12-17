# FACTORY.md: team FPTUS

How our factory is built, why, what it costs, and how it catches bad work. Another team
should be able to stand it up from this file and `mandates/` alone.

> Status: draft written before the submitted run. Sections marked **TO MEASURE** are filled
> from the practice runs (15-18 Dec) and the submitted run (19 Dec).

## 1. The idea in one paragraph

One strong cloud model coordinates; open-weights models running on the team's own
machines do most of the building; an independent cloud reviewer, on a different machine
and a different model, checks every handoff. The seats talk only in the Band room, so every assignment, rejection and fix is in
the room log. Heavy, slow commands (builds, test suites, container builds) can be pushed
to a small compute grid made of the team's machines, so a local model generating tokens
never competes with a check for the same CPU.

## 2. Seats

| Seat | Owns | Harness | Model | Runs on |
|---|---|---|---|---|
| coordinator | plan, split, dispatch, accept, final report | Claude Code | `claude-opus-5-5` (effort high) | Windows master PC (cloud model) |
| builder | implement one scoped work item at a time, commit, hand off | OpenCode | `qwen4-35b-a3b` | Windows master PC, local GPU |
| reviewer | independent check of every handoff, accept or reject with evidence | Claude Code | `claude-sonnet-5-5` (effort high) | team Mac, which also runs Docker and the event checks and serves no local model; the model is in the cloud |
| builder-2 | small, fully specified items (build files, run instructions, packaging) | OpenCode | `ornith-1.5-9b` | team laptop (MSI, RTX 4060 Laptop 8 GB), local GPU |
| builder-3 | implement one scoped work item at a time, like builder | Antigravity CLI (`agy acp`) | `gemini-4-hydrogen` (effort high) | second NVIDIA laptop; the model is in the cloud |

Mandates: [`mandates/coordinator.md`](mandates/coordinator.md),
[`mandates/builder.md`](mandates/builder.md), [`mandates/builder-2.md`](mandates/builder-2.md),
[`mandates/builder-3.md`](mandates/builder-3.md), [`mandates/reviewer.md`](mandates/reviewer.md).
The builders share one mandate text; only the header lines (`Harness:`, `Model:`, `Effort:`,
`Provider:`) differ. The coordinator splits work items between them.

### Machines

Five machines in three places, joined into one compute grid over encrypted peer-to-peer
links (section 4.3). A model never generates on the machine that runs the checks.

| Machine | Hardware | Seats | Grid role |
|---|---|---|---|
| Windows PC | i5-14600KF, 48 GB RAM, RTX 5060 Ti 16 GB | coordinator, builder | grid master |
| MacBook Air | 10 cores, 32 GB unified memory | reviewer | worker tagged `test-runner`; runs Docker, the builders' test suites and the event checks |
| MSI laptop | 16 threads, 15.7 GB RAM, RTX 4060 Laptop 8 GB | builder-2 | worker |
| second NVIDIA laptop | 12 threads, 15.7 GB RAM, RTX 4050 Laptop 6 GB | builder-3, on a cloud model: 6 GB is too little for a 9B model with its context | worker |
| Lenovo laptop | 16 threads, 15.3 GB RAM, AMD Radeon 780M integrated GPU (shares system RAM, about 3.6 GB usable) | none: an integrated GPU sharing 15 GB of RAM runs a 9B model too slowly for a seat | records the video; its worker is switched off during the run |

Builders do not run long test suites on the machine whose GPU is generating for them. They
send them to the worker that carries the user tag `test-runner`:
`oxideswarm submit --require-tag test-runner --workspace <name> --sync . --wait --command ...`
copies only the changed files into a persistent workspace and runs the suite there.

The Lenovo laptop first held that tag (16 Dec). On 17 Dec it moved to the Mac, because the
Lenovo records the video and a test run would compete with the recording. A second reason
came from a test through the grid on 17 Dec: the harness installs and starts on the Mac,
but a task confined by `--isolation fs` is refused by Docker (`permission denied` on
`docker.sock`), so no sandboxed worker can build an image. The Mac's worker is therefore
switched to `--isolation off` with the `test-runner` tag by a script its owner runs
(`Mac-Test-Runner-FPTUS.zip`, which also restores the sandbox). Tested on 17 Dec after the
switch: `harness run --track toy --stage 1`, sent from the PC with `--require-tag test-runner`,
built the image with Docker 29.9.2 on the Mac, started the service and ran the suite in
3.5 s (the untouched scaffold, so 2 checks pass and 6 answer 501, as expected). Any enrolled machine can
then run commands with the Mac user's rights; the grid has four approved machines.

### Local model of the builder

- Model: Qwen4-35B-A3B (mixture of experts, 35B total, about 3B active per token), the
  community `GSQ-RCO IQ3_XXS` GGUF quantization plus its `ngram Q8_0` embedding table.
- Provider: llama.cpp `llama-server` b13364, CUDA 13.5 (local), IQ3_XXS, alias `qwen4-35b-a3b`.
- Hardware: Intel i5-14600KF, 48 GB DDR4, NVIDIA RTX 5060 Ti 16 GB. All 40 layers on the
  GPU; the n-gram table is memory-mapped from an internal NVMe drive.
- Server command (OpenAI-compatible endpoint on loopback only):

  ```text
  llama-server -m Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-00001-of-00002.gguf -ngl 99 -fa on
      -c 65536 -ctk q8_0 -ctv q8_0 --jinja --alias qwen4-35b-a3b --host 127.0.0.1 --port 8081
      --spec-type draft-mtp --spec-draft-n-max 3
  ```

- Measured on this machine (16 Dec):

  | Measure | Result |
  |---|---|
  | prompt processing, 2k tokens | about 2,150 tokens/s |
  | generation, empty context | about 70 tokens/s |
  | generation at 16k context | about 69 tokens/s |
  | generation with MTP draft (code) | 133 tokens/s, 88% of drafted tokens accepted |
  | generation with MTP draft (prose) | 98 tokens/s |
  | 19,456-token prompt through the API | read in 11 s |
  | VRAM, 32k context + MTP | 15.8 of 16.3 GB |
  | VRAM, 64k context, 16-bit KV cache | 16.0 of 16.3 GB (too tight) |
  | VRAM, 64k context, q8 KV cache + MTP (17 Dec) | 15.96 of 16.3 GB, 138 tokens/s on code: what we run |

- Why 64k: in a 17 Dec connection test, a builder seat's start-up text (OpenCode's system
  prompt and tools, Band's instructions, the mandate) already took 22.9k of a 32k context,
  leaving about 10k for the spec and the code. A q8 KV cache halves the cache's memory, so
  64k fits where 32k did before.
- OpenCode points at `http://127.0.0.1:8081/v1` as an OpenAI-compatible provider, with the
  model's context limit set to match the server, and with Band's no-reply tool switched off
  (`"tools": {"jam-runtime_jam_no_reply": false}`): in the 17 Dec connection test the 9B
  builder ran the requested commands and then settled the message with that tool twice,
  even after its mandate required a reply, so the room never saw its answer. In Band
  Desktop, raise "Stop idle agents after" above its 600 s default, so a seat waiting for a
  long review is not stopped.

### Local model of builder-2

A 9B open-weights model fits wholly in the laptop's 8 GB GPU, so nothing is offloaded to its
15.7 GB of system RAM. Both candidates are installed and measured by the laptop's owner with
the `Model-9B` script (download, SHA256 check, benchmark, launcher):

- **Ornith-1.5-9B** (default), `Ornith-1.5-9B-Q4_K_M.gguf` from `ornith-ai/Ornith-1.5-9B-GGUF`
  (5.38 GiB, MIT), alias `ornith-1.5-9b`. Provider: llama.cpp `llama-server` b13364 (local,
  CUDA 13.5), Q4_K_M, KV cache q8; context measured on the laptop (the upgrade script tries
  64k, then 48k, and keeps the largest that leaves 300 MB of VRAM free; **TO MEASURE**: the
  result). Chosen on 16 Dec because its model card reports about
  twice the agentic coding score of Qwen3.5-9B at the same size (Terminal-Bench 2.1: 46.2
  against 21.3; SWE-bench Verified: 70.6 against 53.2). Those are the publisher's numbers,
  not ours: the toy practice run confirms the choice or reverts it.
- Qwen3.5-9B (fallback), `Qwen3.5-9B-UD-Q4_K_XL.gguf` from `unsloth/Qwen3.5-9B-GGUF`
  (5.56 GiB, Apache-2.0), alias `qwen3.5-9b`.

Before a seat uses its model, a setup script installs a pinned OpenCode (1.19.6), writes a
global OpenCode configuration outside every repository, and runs a smoke test: the model must
read a file, write the sum of its numbers to another file and print it with a shell command.
On the builder's machine this passed in 17 seconds (16 Dec).

Hardware (measured through the grid, 16 Dec): NVIDIA RTX 4060 Laptop GPU 8 GB (driver
610.78), 16 logical CPUs, 15.7 GB RAM. Speed and VRAM: **TO MEASURE**.

## 3. Setup, step by step

1. **Band Desktop**: create the seats above, each with its own seat identity; add all of
   them to one room; check that `@handle` messages reach every seat and that each replies.
   Seats on other machines belong to teammates' Band accounts and join the room as approved
   contacts. Each seat's instructions are its mandate file, linked with "Choose instructions
   file" from the seat's own clone, with nothing typed beside it. Claude Code seats use the
   machine's Claude login, so Band's minimal mode (which needs an API key) is not used;
   instead no global `CLAUDE.md` exists on those machines and each seat works in a fresh
   clone, so no project memory carries over.
   Every machine sets "Human approval wait" to deny after 5 minutes: a permission request
   nobody answers is refused and the seat works around it instead of stalling the factory.
   Seats can also be created without the UI, which is what our per-machine installers do
   after installing the model, OpenCode and Band:
   `band agent create --name builder-2 --handle builder-2 --cwd <clone> --transport opencode --spawn-command opencode --spawn-arg acp --runtime-model llamacpp/ornith-1.5-9b --runtime-approval approve-all --git-author-name builder-2 --instructions-file <clone>/mandates/builder-2.md`
   (a Claude Code seat: `--transport claude-code-cli --spawn-command claude --runtime-model sonnet`;
   the Antigravity seat: `--transport acp --spawn-command <path to agy.exe> --spawn-arg acp
   --runtime-model gemini-4-hydrogen --acp-options '{"thought_level":"high"}'`, after one
   `agy` sign-in with a Google account; Band cannot pass owner instructions to an ACP runtime,
   so the installer copies the mandate into the clone's `.agents/rules/` with
   `trigger: always_on`, which Antigravity rereads before every turn, and lists that folder in
   `.git/info/exclude` so it is never committed),
   then `band contacts request <owner> --as <account>/<seat>` so the room owner can approve
   it. Set `--git-author-name` for every seat: without it Band commits under the account
   owner's Git name, whatever the clone's own Git configuration says.
2. **Result repository**: the seats run on four machines, so the result repository is a
   shared Git remote (a GitHub repository of the team's organization) and each seat's
   machine has its own clone, configured with that seat's Git name and email. Seats pull
   before they start an item and push before they hand off; a handoff names a pushed
   commit hash. A `.gitattributes` keeps LF line endings, so files written on Windows still
   run inside Linux containers.
3. **Local model**: download llama.cpp and the GGUF files, start `llama-server` as above,
   point OpenCode at it through a global configuration (not in the repository). OpenCode is
   pinned to 1.19.6 with auto-update off, because later versions changed the configuration
   format.
4. **Compute grid (optional, see 4.3)**: OxideSwarm 0.4.11 (open source,
   <https://github.com/DuongNAD/OxideSwarm>). One machine runs the master
   (`oxideswarm master --p2p`); the others join from a kit made with
   `oxideswarm usb create --machines N --gpu`. The kit installs a per-user worker with
   filesystem isolation (`--isolation fs`), joins over an encrypted peer-to-peer link
   (relay when needed, so machines in different places work without port forwarding), and
   each machine is approved with a 6-digit pairing code. A tray icon on Windows shows
   whether the worker runs and lets its owner switch it off.
5. **Before the submitted run**: every machine approved and online, every seat started,
   saved or shared memory of every seat empty (Claude Code project memory and any global
   `CLAUDE.md` / `AGENTS.md` cleared or moved into `mandates/`), the coordinator started in
   the result repository's folder, not in any folder that carries notes from practice.

## 4. Design choices and what they cost

### 4.1 Cloud models judge, local models build

Planning, splitting a specification and judging whether a handoff meets it is where a weak
model loses the most. Writing code for one small, fully specified work item is where a
local model is good enough and costs nothing per token. So cloud models plan and judge
(coordinator and reviewer), and the local ones produce most of the code tokens.
Cost: two cloud seats' tokens (see `usage.json`), plus electricity and the GPUs being busy.

### 4.2 The reviewer is a strong cloud model on its own machine

The reviewer is the factory's quality gate: a weak reviewer accepts work that misses an
edge case of the specification, and the stage then fails the hidden checks. We first
planned a local 9B model for it and dropped that: a cheap model is fine for writing a small,
fully specified item, but not for deciding whether work meets a whole specification. So the
reviewer runs Claude Sonnet, a different model from both the coordinator and the builder,
which makes its review independent of their mistakes.

Its harness runs on the team's Mac, which serves no local model. The event guide warns that
a model generating on the machine that runs the checks makes checks fail on timing alone;
here the checks run where nothing else generates. The event harness and Docker also run
natively on macOS, where on Windows they would need WSL2. The reviewer builds and runs the
committed revision from a clean checkout, not the builder's workspace.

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
- A bad result we caught: **TO MEASURE** (filled from the practice runs).

## 6. Measured time and spend

| Run | Stages reached | Delivery time | Cloud tokens / cost | Local tokens / GPU time |
|---|---|---|---|---|
| practice | **TO MEASURE** | | | |
| submitted run | **TO MEASURE** | | from `usage.json` | from `llama-server` logs |

`usage.json` covers Claude Code seats only. Seats on OpenCode are reported here: model,
tokens (from the `llama-server` timing logs), wall time, and the hardware above.

## 7. What we tried and dropped

- **Ollama** for the local models: heavier to install on teammates' machines and slower to
  update than llama.cpp; replaced by `llama-server`.
- **A local 9B model as reviewer** (Qwen3.5-9B on the 8 GB laptop): too weak a gate for
  whole-specification review; the reviewer moved to Claude Sonnet on the Mac and the 9B
  model to `builder-2`.
- **A local model for the reviewer on the Mac** (Qwen4-35B-A3B in MLX, about 21 GB of the
  Mac's 32 GB): the Mac runs the checks, and a model generating there competes with the
  service under test for CPU and memory, so checks could fail on timing alone. The reviewer
  stays a cloud model.
- **Installing models through the compute grid**: the worker's sandbox may only write to the
  laptop's system drive, which had 7.3 GB free; the laptop's owner runs the install script
  instead, and it picks the drive with the most free space.
- **64k context with a 16-bit KV cache** for the builder: fits only with 0.3 GB of VRAM to
  spare. 32k was too small instead (see the builder's model section), so we kept 64k and
  moved the KV cache to q8.
- **TO MEASURE**: anything else that failed in practice.
