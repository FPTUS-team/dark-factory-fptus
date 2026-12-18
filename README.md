# Team FPTUS: Dark Factory entry

Track: **Exposure**. Starfield Labs × BAND Dark Factory Hackathon, December 2026.

Our band builds the service from each stage's specification with no human in the loop after
dispatch. Claude Opus plans, three builders on Gemini write the code in parallel on three
machines, and Claude Sonnet reviews every handoff on the machine that runs the checks.

## Team

| Member | Owns |
|---|---|
| Nguyễn Anh Dương | the factory (seats, mandates, machines, compute grid), coordinator and builder seats |
| **TO FILL** | |

## The factory in one table

| Seat | Harness | Model | Machine |
|---|---|---|---|
| coordinator | Claude Code | `claude-opus-5-5` (effort high) | Windows PC |
| builder | Antigravity CLI | `gemini-4-hydrogen` (effort high) | Windows PC |
| builder-2 | Antigravity CLI | `gemini-4-hydrogen` (effort high) | Dell Windows machine |
| builder-3 | Antigravity CLI | `gemini-4-hydrogen` (effort high) | MacBook Air |
| reviewer | Claude Code | `claude-sonnet-5-5` (effort high) | MacBook Air; also runs Docker and the event checks |

All five are cloud models. We first ran open-weights models on our own GPUs as builders;
what that cost and why we dropped it is in section 7 of [`FACTORY.md`](FACTORY.md).

Every assignment, review and fix happens in the Band room with `@handle` messages. Long
builds and test runs may go to a small compute grid of the team's machines
([OxideSwarm](https://github.com/DuongNAD/OxideSwarm)), and the seat that ran them posts the
result in the room. How it is set up, why, what it cost and how it catches bad work:
[`FACTORY.md`](FACTORY.md).

## How to read this repository

| Path | What it is |
|---|---|
| [`FACTORY.md`](FACTORY.md) | the factory: seats, setup, design choices, costs, failure handling, what we dropped |
| [`mandates/`](mandates/) | one file per seat, named after the seat; each starts with its harness, model and effort |
| `room.json` | the whole Band room of the submitted run, downloaded unchanged |
| `usage.json` | tokens per model for the Claude Code seats (`harness usage`); the Antigravity seats are reported in `FACTORY.md` |
| `stage-1/` … | one complete service per finished stage, each with its `Dockerfile`, `RUN.md` and source |

Each stage folder is the previous one carried forward and widened to the next specification.
To run one, follow its `RUN.md`; in short:

```sh
docker build -t fptus-stage-1 stage-1
docker run --rm -p 8080:8080 fptus-stage-1
```

The exact port and any settings are in that stage's `RUN.md`.

## Results

| | |
|---|---|
| Stages completed | **TO FILL** after the submitted run |
| Delivery time | **TO FILL** (first to last room message) |
| Spend | see `usage.json` and section 6 of `FACTORY.md` |
| Demo | **TO FILL** (URL) |
| Video | **TO FILL** (URL) |

## Rules we kept

- The dispatched task is the only human input; no seat asks a human anything afterwards.
- No code under `stage-N/` is written by hand; every commit comes from a seat.
- Mandates are generic: they describe how the factory works, never this track.
- Every seat started the submitted run with no saved or shared memory.
