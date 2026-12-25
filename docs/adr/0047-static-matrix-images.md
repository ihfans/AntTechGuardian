<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0047: Container images from a static matrix

- Status: Accepted
- Date: 2026-12-25

## Context

Workflows often test against several images: `postgres:${{ matrix.version }}`
with a list of versions in the same file. ADR-0030 left every expression
unresolved, since a list made with wrong rules would look complete. GitHub
documents how it makes the combinations, and the source of its runner shows
the details, so the list can be made with the right rules.

## Decision

**What is filled in.** Expressions that are only a value of the matrix:
`matrix.image`, `matrix.os.image`, `matrix['image']`. An image with any other
expression (`||`, functions, `inputs`) stays unresolved as a whole. The value
for `container` or for one service can also be a mapping with an `image`.
`services` as one expression stays unresolved.

**Combinations** follow GitHub: the product of the lists, then `exclude`,
where the keys of an item are enough for a match, then `include`. An item of
`include` adds its other keys to each combination with the same values, never
replaces a value of the lists, and becomes a combination of its own when none
fits. Values are compared as in GitHub's expressions: texts without regard to
case, different types as numbers.

**Values** are written as GitHub writes them. `3.10` without quotes is the
number 3.1. Notations of numbers that YAML versions read differently, such
as `012` and `1e3`, are not converted; the image stays unresolved.

**What an expression decides stays open.** The known images are packages, and
the image as written is an unresolved requirement as well, when

- a list, one of its entries that the image uses, `include` or `exclude`
  comes from an expression;
- an expression in a value decides whether an item fits a combination. The
  combination stays in after `exclude`, and an item of `include` counts as a
  combination of its own;
- a combination gives a text that is not a valid image, or
- no combination gives an image. That is valid (an empty image means no
  container), but nothing else in the report would show it.

An expression in a list that the image does not use changes nothing: every
combination still has one of the known images.

A matrix that is one expression, that GitHub would refuse, or that exceeds
the limits is not known at all. This is never a parse error, as before.

**Limits.** 4,096 combinations of the lists (GitHub runs at most 256 jobs
for a matrix, counted after `exclude`), the same number of further ones from
`include`, and for each file 16,384 images and about a million steps of work.
Long texts cost more. Aliases can share a matrix between any number of jobs,
so it is expanded once, and all jobs share the limits.

## Consequences

- Images behind a matrix are packages like others, with the line of the key
  that uses them, not that of the list.
- The conditions of a job (`if`) are not evaluated. An image that is listed
  but never runs is reported.
- Values of the matrix in `uses` do not exist: GitHub allows no expression
  there.
