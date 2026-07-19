# Chapter 14: Project Book Assembly Guide

## 14.1 Purpose Of This Final Chapter

This chapter explains how to turn the source material in this folder into the final submitted project book. It is written for practical use. The technical chapters give you content. This chapter tells you how to package that content into an 80 to 150 page academic document.

## 14.2 Recommended Final Book Structure

Use the following order in the submitted book:

1. title page
2. approval page if required
3. declaration
4. acknowledgements
5. abstract
6. table of contents
7. list of figures
8. list of tables
9. Chapter 1: introduction and executive summary
10. Chapter 2: problem context and objectives
11. Chapter 3: requirements, threat model, and scope
12. Chapter 4: system architecture
13. Chapter 5: runtime, transport, and message flow
14. Chapter 6: cryptography and admission control
15. Chapter 7: overlay maintenance and reconnection
16. Chapter 8: anonymity mechanisms and hidden services
17. Chapter 9: persistence, ADS, DHT, and resources
18. Chapter 10: simulator and dashboard workflow
19. Chapter 11: implementation reference
20. Chapter 12: testing and evaluation
21. Chapter 13: limitations and future work
22. conclusion
23. references
24. appendices

You can either keep the conclusion inside Chapter 13 or split it into a short separate conclusion section depending on university format.

## 14.3 Suggested Page Allocation

The following page allocation is realistic:

- front matter: 6 to 12 pages
- introduction and problem chapters: 8 to 14 pages
- architecture and implementation chapters: 20 to 35 pages
- protocol, crypto, and anonymity chapters: 20 to 35 pages
- persistence, simulator, and dashboard chapters: 10 to 18 pages
- testing and evaluation chapter: 10 to 18 pages
- limitations, conclusion, future work: 6 to 12 pages
- appendices: 5 to 20 pages

This comfortably supports the requested 80 to 150 page target.

## 14.4 How To Increase Depth Without Writing Empty Filler

To increase the final page count in a legitimate way, add:

- architecture diagrams
- message sequence diagrams
- wire-format tables
- constant tables
- test matrices
- dashboard screenshots
- ADS recovery screenshots
- hidden circuit lab screenshots
- selected code snippets with explanation
- scenario output tables
- comparison tables between original design and final implementation

This produces useful pages, not filler pages.

## 14.5 Best Figures To Add

Recommended figures:

- overall system architecture diagram
- runtime data-flow diagram from browser to dashboard to simulator DLL
- handshake sequence diagram
- invitation token validation flow
- gossip and random-walk discovery flow
- hidden-service introduction and rendezvous sequence
- ADS replica and recovery layout
- dashboard topology screenshots at different scales

These figures will make the final book look much more complete.

## 14.6 Best Tables To Add

Recommended tables:

- project objectives versus implemented components
- protocol message types and meanings
- constants and configuration values
- test suites and covered subsystems
- strengths, limitations, and future work priorities
- module responsibilities by file

Tables add both readability and page value.

## 14.7 Good Appendix Content

Use appendices for:

- selected code excerpts
- full CLI or API option tables
- sample serialized message layouts
- dashboard endpoint descriptions
- extra screenshots
- long test output excerpts
- team contribution matrix

Appendices are an easy way to raise total page count while keeping the main body readable.

## 14.8 Suggested Writing Responsibilities For A Team

If this is a multi-student project, a clean division is:

- student 1: cryptography, identity, invitation, and handshake chapters
- student 2: architecture, runtime, group management, gossip, and reconnection
- student 3: circuits, hidden services, transport normalization, NAT behavior
- student 4: simulator, dashboard, ADS persistence, testing, evaluation, and assembly

This division matches the actual repository structure well.

## 14.9 Language And Tone Guidance

The final book should sound like:

- an engineering report
- a cybersecurity prototype study
- an honest implementation thesis

Avoid:

- exaggerated claims
- vague phrases such as "very secure" without mechanism detail
- claims of full anonymity equivalence to mature public networks
- claims of implemented AI if AI is not present in the code

Prefer precise sentences such as:

- "the system derives transport subkeys from a post-quantum shared secret"
- "the current runtime is best demonstrated through the simulator DLL and dashboard"
- "the hidden-service flow is implemented as a research prototype"

## 14.10 Submission Checklist

Before final submission, confirm that the book includes:

- correct project title
- honest abstract
- architecture figure
- protocol message table
- test and evaluation chapter
- dashboard screenshots
- clear implemented-versus-future-work distinction
- references to post-quantum and anonymity literature
- conclusion and future work

## 14.11 Final Advice

The best final book will not try to hide the project’s prototype nature. Instead, it will show:

- breadth of implemented work
- clarity of architecture
- seriousness of the security design
- usefulness of the simulator and tests
- maturity of the engineering discussion

That combination is exactly what gives this project the potential to become a strong graduation book.
