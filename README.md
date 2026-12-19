# Team FPTUS: Dark Factory entry

Track: **Exposure**. Starfield Labs × BAND Dark Factory Hackathon, December 2026.

Our band built all four stages of the Exposure service from the specifications. Humans sent
two messages into the run room: the dispatch, and one wake-up after a quota stall
([`FACTORY.md`](FACTORY.md) section 4.4). Claude Opus plans, three builders on Gemini write the code in parallel on three
machines, and Claude Sonnet reviews every handoff on the machine that runs the checks.

## Team

| Member | Owns |
|---|---|
| Nguyễn Anh Dương | the factory (seats, mandates, machines, compute grid), coordinator and builder seats |
| [letuannghia1007-profile](https://github.com/letuannghia1007-profile), [trantrongnghia2k6-sketch](https://github.com/trantrongnghia2k6-sketch), [hoanghieu1526](https://github.com/hoanghieu1526) | the team's other machines and the seats on them; co-owners of this repository |

## The factory in one table

| Seat | Harness | Model | Machine |
|---|---|---|---|
| coordinator | Claude Code | `claude-opus-5-5` (effort high) | Windows PC |
| builder | Antigravity CLI | `gemini-helium` (effort high) | Windows PC |
| builder-2 | Antigravity CLI | `gemini-helium` (effort high) | Dell Windows machine |
| builder-3 | Antigravity CLI | `gemini-helium` (effort high) | MacBook Air |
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
| Stages completed | **4 of 4**: harness on a clean clone, stages 1-4 pass, claimed stage 4 |
| Delivery time | 4 h 40 min from the dispatch to the final report, including 2 h 30 min idle while the builders' quota reset; stages 1-3 in 90 min, stage 4 in 31 min of work |
| Spend | Claude output tokens: Opus 244,819, Sonnet 225,842 (`usage.json`); Antigravity: 1,209 builder tool calls (section 6 of `FACTORY.md`) |
| Video | https://youtu.be/ID0vqkYKAL4 |

## Rules we kept

- No seat asks a human anything after the dispatch. The one other human message, a wake-up
  after a quota stall, is recorded in full in `FACTORY.md` section 4.4.
- No code under `stage-N/` is written by hand; every commit comes from a seat.
- Mandates are generic: they describe how the factory works, never this track.
- Every seat started the submitted run with no saved or shared memory.
