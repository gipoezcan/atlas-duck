# One "unverified" badge per group of agent strings

Spec 5.6 marks every agent-supplied string as unverified. The first implementation put an "unverified" badge in front of each string. The approvals UX review (B11) found that a request row or a redaction tree then showed 24 or more identical pills, and the signal drowned in them. Decided with the user on 2026-12-09.

- **One badge per group.** `AgentTextGroup` shows the badge once, as the first thing of a run of agent strings (a queue row's agent name and reason, the redaction tree). A string outside a group still gets its own badge. The badge comes before the strings it covers, so a reader meets it first.
- **Kept on every value.** Each string is still quoted (“…”), still wrapped in `<bdi>` (bidi isolation), and still carries its own "unusual characters" flag when the classifier flagged it. A value stays told apart from the UI's own text, and a flagged value is marked where it is.
- **Scope in words.** A group's badge is followed by a note naming what it covers, since the badge alone names no scope. The redaction tree's note sits above the tree, and the tree is labelled "Data to release"; together they name the scope.

## Consequences

In a redaction tree that scrolls, the note can be out of view while a deep value is on screen. The quotes, the isolation and the unusual-characters flag on that value remain, but its "unverified" badge does not. We accept this: the tree holds nothing but agent or server text, and the label and the note say so. If a value ever has to carry its own badge again, `AgentText` outside an `AgentTextGroup` already does.
