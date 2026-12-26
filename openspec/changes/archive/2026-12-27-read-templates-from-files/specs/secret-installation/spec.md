## ADDED Requirements

### Requirement: A template's text may come from a file

A template SHALL take its text from `content` or from `file`, read at evaluation, and SHALL be refused at evaluation when both or neither are set.
A template's rendered name SHALL be its `name`, defaulting to its attribute name, and two templates of one name SHALL be refused.

#### Scenario: A template read from a file under another name

- **WHEN** a template sets `file` to a file holding placeholders and `name` to another name
- **THEN** the rendered template is installed under that name with the file's text substituted

#### Scenario: Both sources are refused

- **WHEN** a template sets both `file` and `content`
- **THEN** evaluation fails naming the template
