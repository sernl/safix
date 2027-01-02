--------------------------- MODULE Removal ---------------------------
EXTENDS Naturals
CONSTANT ForgetJournal
VARIABLES split, marker, files, staged, vault, outer, state
vars == <<split, marker, files, staged, vault, outer, state>>
Paths == {"declarations", "ciphertext", "policy", "exposures", "signatures"}
Init == /\ split \in BOOLEAN /\ marker = FALSE /\ state = "ready"
        /\ files = {} /\ staged = {} /\ vault = 0 /\ outer = 0
Begin == /\ state = "ready" /\ marker' = TRUE /\ state' = "install"
         /\ UNCHANGED <<split, files, staged, vault, outer>>
Install == /\ state = "install" /\ files # Paths
           /\ \E p \in Paths \ files: files' = files \cup {p}
           /\ UNCHANGED <<split, marker, staged, vault, outer, state>>
VaultPaths == IF split THEN {"ciphertext"} ELSE Paths
Stage == /\ state = "install" /\ files = Paths /\ staged' = VaultPaths
         /\ state' = "commit" /\ UNCHANGED <<split, marker, files, vault, outer>>
Commit == /\ state = "commit" /\ vault' = 1 /\ outer' = IF split THEN 0 ELSE 1
          /\ state' = "publish" /\ UNCHANGED <<split, marker, files, staged>>
Crash == /\ state \in {"install", "commit", "publish", "recover"}
         /\ state' = "recover" /\ marker' = ~ForgetJournal
         /\ UNCHANGED <<split, files, staged, vault, outer>>
Rollback == /\ state = "recover" /\ marker /\ vault = 0 /\ files # {}
            /\ staged' = {} /\ \E p \in files: files' = files \ {p}
            /\ UNCHANGED <<split, marker, vault, outer, state>>
Publish == /\ state \in {"recover", "publish"} /\ marker /\ vault = 1
           /\ outer' = 1 /\ staged' = Paths /\ state' = "publish"
           /\ UNCHANGED <<split, marker, files, vault>>
Finish == /\ state \in {"recover", "publish"} /\ marker /\ vault = outer
          /\ files = staged /\ (vault = 1 \/ files = {})
          /\ marker' = FALSE /\ state' = "done"
          /\ UNCHANGED <<split, files, staged, vault, outer>>
Next == Begin \/ Install \/ Stage \/ Commit \/ Crash \/ Rollback \/ Publish \/ Finish
        \/ (state = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Recoverable == /\ vault >= outer /\ (vault = 1 => files = Paths)
               /\ (~marker => /\ outer = vault /\ files = staged
                              /\ files = (IF vault = 1 THEN Paths ELSE {}))
=====================================================================
