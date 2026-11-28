---
name: Feature request
about: Suggest an idea that makes the pipeline more powerful
title: "[feature] "
labels: enhancement
assignees: ""
---

## Problem

What problem does this solve? What can't you do today, or what's painful?

## Proposal

What should change? Be concrete — which stage, tool, or file, and how it
should behave.

## Alternatives considered

What else did you consider, and why doesn't it work?

## Notes

- Must keep the human approval gate intact: nothing may run a stage or a
  state-changing write without a human approving the proposal first.
- Must not add per-tool API keys, per-tool models, or a local model endpoint.
- If it touches findings or reports, say how validated vs. unvalidated is
  preserved.
