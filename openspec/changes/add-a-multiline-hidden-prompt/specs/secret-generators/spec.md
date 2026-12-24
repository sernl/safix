## ADDED Requirements

### Requirement: A multiline-hidden prompt reads several lines without echo, twice

A prompt of type `multiline-hidden` SHALL be read on a terminal with echo off and the input typed before it discarded, twice, each entry ended by the terminal's end-of-file character.
Its answer SHALL be the lines entered joined by newlines: an end-of-file at the start of a line SHALL NOT add the newline before it, and one after part of a line SHALL end the entry with that part as its last line.
On a stream its answer SHALL be every line up to one reading `EOF`, joined the same way, read once.

#### Scenario: A pasted key is read twice and joined

- **WHEN** an operator types two lines, a return and `^D`, and then the same again
- **THEN** neither line appears on the terminal
- **AND** the answer is the two lines with one newline between them and none after

#### Scenario: Two entries that differ are refused

- **WHEN** the second entry differs from the first
- **THEN** the run is refused with `safix::entries_differ` and nothing is written

#### Scenario: A stream answers it and the prompt after it

- **WHEN** standard input carries two lines, a line reading `EOF`, and one more line, and the run has no terminal
- **THEN** the `multiline-hidden` answer is the two lines joined by a newline
- **AND** the next prompt is answered with the line after the marker
