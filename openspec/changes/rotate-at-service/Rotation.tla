------------------------- MODULE Rotation -----------------------------
CONSTANT Fault
VARIABLES head, service, owner, delayed, overlap, issued, clients
vars == <<head, service, owner, delayed, overlap, issued, clients>>
Init == /\ head = "initial" /\ service = {"old"} /\ clients = {"old"}
        /\ owner = 0 /\ delayed = FALSE
        /\ overlap \in BOOLEAN /\ issued \in BOOLEAN /\ (issued => overlap)
Acquire == /\ owner = 0 /\ owner' \in {1, 2}
           /\ UNCHANGED <<head, service, delayed, overlap, issued, clients>>
Crash == /\ owner # 0 /\ owner' = 0
         /\ UNCHANGED <<head, service, delayed, overlap, issued, clients>>
Install == IF overlap THEN {"old", "new"} ELSE {"new"}
Step == /\ owner # 0 /\ UNCHANGED <<owner, overlap, issued>>
        /\ \/ /\ head = "initial" /\ head' = "pending"
              /\ service' = IF issued THEN Install ELSE service
              /\ UNCHANGED <<delayed, clients>>
           \/ /\ head = (IF Fault = "early" THEN "initial" ELSE "pending")
              /\ service = {"old"} /\ ~issued /\ delayed' = TRUE
              /\ UNCHANGED <<head, service, clients>>
           \/ /\ head = "pending" /\ service = Install /\ Fault # "stall"
              /\ head' = IF overlap THEN "retained" ELSE "done"
              /\ UNCHANGED <<service, delayed, clients>>
           \/ /\ head = "pending" /\ service = {"old"}
              /\ (~delayed \/ Fault = "late") /\ head' = "abandoned"
              /\ UNCHANGED <<service, delayed, clients>>
           \/ /\ head = "retained" /\ clients' = {"new"}
              /\ head' = "authorized" /\ UNCHANGED <<service, delayed>>
           \/ /\ head = "authorized" /\ service' = {"new"}
              /\ UNCHANGED <<head, clients, delayed>>
           \/ /\ head = "authorized" /\ service = {"new"} /\ head' = "done"
              /\ UNCHANGED <<service, clients, delayed>>
ReplyLost == /\ delayed /\ delayed' = FALSE
             /\ service' = IF service = {"old"} THEN Install ELSE service
             /\ UNCHANGED <<head, owner, overlap, issued, clients>>
Next == Acquire \/ Crash \/ Step \/ ReplyLost
Spec == Init /\ [][Next]_vars /\ SF_vars(Step) /\ WF_vars(Acquire) /\ WF_vars(ReplyLost)
Recoverable == service \subseteq CASE head \in {"initial", "abandoned"} -> {"old"}
                                  [] head = "done" -> {"new"}
                                  [] OTHER -> {"old", "new"}
Continuous == overlap => clients \subseteq service
Finished == <>(head \in {"done", "abandoned"})
=======================================================================
