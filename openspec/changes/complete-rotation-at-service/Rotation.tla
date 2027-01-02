------------------------- MODULE Rotation -----------------------------
CONSTANT Fault
VARIABLES head, service, owner, delayed, overlap, issued, clients, first, parts
vars == <<head, service, owner, delayed, overlap, issued, clients, first, parts>>
Initial == IF first THEN {} ELSE {"old"}
Init == /\ first \in BOOLEAN /\ head = "initial" /\ service = Initial /\ clients = Initial
        /\ parts = <<Initial, Initial>>
        /\ owner = 0 /\ delayed = FALSE
        /\ overlap \in BOOLEAN /\ issued \in BOOLEAN /\ (issued => overlap)
        /\ (first => ~issued)
Acquire == /\ owner = 0 /\ owner' \in {1, 2}
           /\ UNCHANGED <<head, service, delayed, overlap, issued, clients, first, parts>>
Crash == /\ owner # 0 /\ owner' = 0
         /\ UNCHANGED <<head, service, delayed, overlap, issued, clients, first, parts>>
Install == IF overlap THEN Initial \cup {"new"} ELSE {"new"}
Step == /\ owner # 0 /\ UNCHANGED <<owner, overlap, issued, first>>
        /\ parts' = IF head = "pending" /\ service = Install
                    THEN <<{"new"}, IF Fault = "split" THEN Initial ELSE {"new"}>>
                    ELSE parts
        /\ \/ /\ head = "initial" /\ head' = "pending"
              /\ service' = IF issued THEN Install ELSE service
              /\ UNCHANGED <<delayed, clients>>
           \/ /\ head = (IF Fault = "early" \/ (first /\ Fault = "uncommitted")
                          THEN "initial" ELSE "pending")
              /\ service = Initial /\ ~issued /\ delayed' = TRUE
              /\ UNCHANGED <<head, service, clients>>
           \/ /\ head = "pending" /\ service = Install /\ Fault # "stall"
              /\ head' = IF overlap /\ ~first THEN "retained" ELSE "done"
              /\ UNCHANGED <<service, delayed, clients>>
           \/ /\ head = "pending" /\ service = Initial /\ ~first
              /\ (~delayed \/ Fault = "late") /\ head' = "abandoned"
              /\ UNCHANGED <<service, delayed, clients>>
           \/ /\ head = "retained" /\ clients' = {"new"}
              /\ head' = "authorized" /\ UNCHANGED <<service, delayed>>
           \/ /\ head = "authorized" /\ service' = {"new"}
              /\ UNCHANGED <<head, clients, delayed>>
           \/ /\ head = "authorized" /\ service = {"new"} /\ head' = "done"
              /\ UNCHANGED <<service, clients, delayed>>
ReplyLost == /\ delayed /\ delayed' = FALSE
             /\ service' = IF service = Initial THEN Install ELSE service
             /\ UNCHANGED <<head, owner, overlap, issued, clients, first, parts>>
Next == Acquire \/ Crash \/ Step \/ ReplyLost
Spec == Init /\ [][Next]_vars /\ SF_vars(Step) /\ WF_vars(Acquire) /\ WF_vars(ReplyLost)
Whole == parts[1] = parts[2]
Recoverable == service \subseteq CASE head \in {"initial", "abandoned"} -> Initial
                                  [] head = "done" -> {"new"}
                                  [] OTHER -> {"old", "new"}
Continuous == overlap => clients \subseteq service
Finished == <>(head \in {"done", "abandoned"})
=======================================================================
