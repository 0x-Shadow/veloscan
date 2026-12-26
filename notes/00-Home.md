---
title: Veloscan - Αρχική
date: 2026-12-26
tags: [veloscan, home]
aliases: [Veloscan Home]
---

# Veloscan — με απλά λόγια

> [!abstract]
> Γρήγορη σάρωση ιστοσελίδας. Βρίσκει αδυναμίες. Δείχνει την απόδειξη.

## Διάβασε με τη σειρά

1. [[01-Idea]] — γιατί το φτιάχνουμε
2. [[02-How-it-works]] — πώς δουλεύει
3. [[03-Folder-map]] — πού ζει κάθε πράγμα
4. [[04-Status-Next]] — τι έγινε / τι μένει
5. [[05-Speed-and-Rust]] — γιατί Rust, γιατί γρήγορα
6. [[06-Make-a-step]] — πώς φτιάχνεις ένα νέο βήμα
7. [[07-Memory-Graph-Docker]] — μνήμη, γράφος, Docker, μικρό σημείωμα AI
8. [[08-Evidence-Graph-Jobs]] — απόδειξη v2, δουλειές, σκορ, benchmark

## Το διάγραμμα

```mermaid
flowchart LR
    YOU["ΕΣΥ"] --> SCAN["ΓΡΗΓΟΡΗ ΣΑΡΩΣΗ<br/>κώδικας, χωρίς AI"]
    SCAN --> CHAIN["ΑΛΥΣΙΔΕΣ<br/>συνδέει ευρήματα"]
    CHAIN --> PICK["ΕΠΙΛΟΓΗ<br/>διαλέγει επόμενο βήμα"]
    PICK --> RUN["ΕΚΤΕΛΕΣΗ<br/>μόνο έτοιμα βήματα"]
    RUN --> SCAN
    CHAIN --> REPORT["ΑΝΑΦΟΡΑ<br/>με αποδείξεις"]
```

> [!tip]
> Σε Obsidian: άνοιξε τον φάκελο `notes/` ως vault, ή αντίγραψέ τον στο vault σου.
