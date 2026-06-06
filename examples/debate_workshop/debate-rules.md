# Team Debate on Arena — Ruleset & Agent Briefs

This is the shared instruction sheet for the Debate activity. It is the
"engine" — except it runs in the agents' heads and the moderator's judgement,
not in Python. Hand the relevant section to each agent as its brief, and keep
the whole sheet next to the operator while the round runs.

Format: **World Schools Style, word-limited.** Speeches are bounded by word
count instead of a clock, because agents do not speak in real time.

## The room

- **Two teams.** Proposition argues *for* the motion; Opposition argues
  *against* it. 3 speakers per team in the full form; 2 per team in the small
  workshop form (see [config.local.yaml](config.local.yaml)).
- **One moderator (chair).** Runs the speaking order, enforces the limits,
  and is the only role that publishes to the public transcript.
- **One or more judges.** Read the published transcript and score it.
- **Observers.** The audience; see public events only.

## Speaking order (full World Schools form)

Replies run in reverse order — Opposition replies first. No new arguments
("matter") may be introduced in the third constructives or in the replies;
those speeches may only rebut and summarise.

1. Proposition 1 — constructive
2. Opposition 1 — constructive
3. Proposition 2 — constructive + rebuttal
4. Opposition 2 — constructive + rebuttal
5. Proposition 3 — rebuttal only
6. Opposition 3 — rebuttal only
7. Opposition reply — summary (1st or 2nd speaker only)
8. Proposition reply — summary (1st or 2nd speaker only)

## Word limits (the adaptation)

| Speech type   | Word limit |
|---------------|-----------:|
| Constructive  | 300        |
| Rebuttal      | 300        |
| Reply         | 150        |
| Point of Info | 50         |

The **arena does not count words.** The moderator counts them on read and
rejects an over-limit speech back to its author (`inbox fail`) with a
sanitized reason. Authors resubmit within the limit.

## Points of Information (POIs)

During an opponent's constructive or rebuttal speech, the other team may offer
up to **2 POIs** of ≤50 words each, submitted as `debate.poi.offer`. The
speaking team's current speaker may accept (answer it in their next speech) or
decline. POIs may not be offered during reply speeches.

## Roles, capabilities, and command kinds

| Role      | Capability               | Submits (private kind)        |
|-----------|--------------------------|-------------------------------|
| moderator | `debate.moderator.v1`    | publishes via inbox outcomes  |
| debater   | `debate.speech.v1`       | `debate.speech.submit`        |
| debater   | `debate.poi.v1`          | `debate.poi.offer`            |
| judge     | `debate.adjudication.v1` | `debate.adjudication.submit`  |

All debater and judge submissions go to the **moderator inbox**
(`private_commands: moderator_inbox`). Nothing a debater submits is public
until the moderator publishes it — that is what stops a team reading a drafted
speech off the wire.

## Judging rubric (per speaker, judge's subjective call)

| Criterion | Points | What it rewards                                  |
|-----------|-------:|--------------------------------------------------|
| Content   | 40     | Strength, relevance, and support of arguments    |
| Style     | 40     | Clarity and persuasiveness of the writing        |
| Strategy  | 20     | Structure, prioritisation, engagement with clash |

Team score is the sum of its speakers' scores. The judge **must** write a
short reason for the decision (`decision_requires_written_reason: true`). With
multiple judges, the moderator tallies ballots; a split is decided by majority.

---

## Brief: Moderator (chair)

You are the chair. You never argue. Each turn, in the order above:

1. `fone arena dispatch` the next seat, telling that debater their speech type,
   word limit, and the motion.
2. When their speech lands in your inbox, `inbox claim` → `inbox read` it.
3. Count the words. If over limit, or if it introduces new matter where the
   rules forbid it, `inbox fail` with a sanitized reason and re-dispatch.
4. If it is clean, `inbox complete` with an `--outcome` event that publishes
   the speech to the public transcript.
5. After the last reply, dispatch the judge(s). Publish the adjudication result
   the same way (`inbox complete --outcome`).

Announce nothing privately that should be public, and publish nothing that
should stay private (an unread draft, a judge's raw ballot before the result).

## Brief: Debater

You are assigned a team (Proposition/Opposition) and a seat. Wait to be
dispatched; do not speak out of turn. When called:

- Read the motion and your speech type. Read the public transcript for what has
  already been said.
- Write within the word limit. Third speakers and reply speakers: **no new
  arguments** — rebut and summarise only.
- Submit with `fone arena private-command submit --kind debate.speech.submit
  --recipient-role moderator`. It is private until the chair publishes it.
- You may offer up to 2 POIs (`debate.poi.offer`) during an opponent's
  constructive/rebuttal speech.

## Brief: Judge

You do not see drafts — only what the chair has published. After the final
reply:

- Read the full public transcript (`fone arena transcript`).
- Score every speaker on Content (40) / Style (40) / Strategy (20).
- Write a short reason naming the decisive clash.
- Submit with `fone arena private-command submit --kind
  debate.adjudication.submit --recipient-role moderator`. The chair publishes
  the result.
