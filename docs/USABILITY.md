# Three-minute interpretation exercise

This is an empty evaluation protocol for five independent participants. No participant has been enrolled. Record only anonymous task codes. Do not collect contact details, private submissions or screen recordings.

## Facilitator preparation

Use an offline supported host and the trusted, disposable RowTotals example from the README. Complete installation and generate examples/current before timing. Give participants only the prompt below and a terminal in the source directory with the environment active. Keep the scoring section hidden. Do not explain the decisions during the exercise.

## Participant prompt

Run the three commands in your assigned order. For each, describe the decision in your own words, point to the evidence that explains it and state a sensible next step. At the end, explain what the strongest result leaves uncertain. You have 180 seconds in total.

```sh
python -B -m tests.scenarios --exercise A
python -B -m tests.scenarios --exercise B
python -B -m tests.scenarios --exercise C
```

## Facilitator scoring

Start when the prompt is shown. Stop after the final answer or at 180 seconds. The exercise harness exits successfully after displaying the expected report. Score the reader’s decision text, never the harness exit. Record technical interruptions separately and do not count an interrupted session as a pass.

- A requires identification of the declaration and absence of an artifact receipt in the approved inventory. Request a signed test receipt for the exact artifact and a new reviewed inventory.
- B requires identification of a digest mismatch despite the same release label. Obtain the correct file or reconcile its signed subject before proceeding.
- C requires identification of a policy match for ordinary QA only. The participant must name either unwitnessed time, possible prior omission or shared custody, without claiming a security guarantee.

Count a pass only if all three decisions and next steps are correct, the participant identifies the missing receipt and a limitation, and the task finishes unaided within 180 seconds. The target is four of five passes. Record observations without inferring scores for absent participants.

| Anonymous code | Order | Seconds | A | B | C | Limitation | Help or interruption | Pass | Short observation |
|---|---|---:|---|---|---|---|---|---|---|
| P01 | ABC | | | | | | | | |
| P02 | BCA | | | | | | | | |
| P03 | CAB | | | | | | | | |
| P04 | ACB | | | | | | | | |
| P05 | CBA | | | | | | | | |
