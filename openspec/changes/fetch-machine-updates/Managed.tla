---------------------------- MODULE Managed ----------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES latest, current, policy, retired, early, pending, ordinary, refused, staged
vars == <<latest, current, policy, retired, early, pending, ordinary, refused, staged>>
Init == /\ latest = 1 /\ current = 1 /\ policy = 1 /\ retired = 0
        /\ early = 1 /\ pending = FALSE /\ ordinary = TRUE /\ refused = FALSE
        /\ staged = 0
\* Document versions 1 -> 2 -> 3. Ordinary is an independent, unchanged service.
\* A third document has both a service consumer and an early consumer.
Stage == /\ staged = 0 /\ latest < 3 /\ staged' = latest + 1
         /\ UNCHANGED <<latest, current, policy, retired, early, pending, ordinary, refused>>
Interrupt == /\ staged # 0 /\ staged' = 0
             /\ UNCHANGED <<latest, current, policy, retired, early, pending, ordinary, refused>>
Commit == /\ staged # 0 /\ staged' = 0 /\ latest' = staged
          /\ current' = staged /\ refused' = FALSE
          /\ pending' = (Fault # "mixed" /\ early # staged)
          /\ UNCHANGED <<policy, retired, early, ordinary>>
Retire == /\ staged = 0 /\ current > retired /\ retired' = current
          /\ UNCHANGED <<latest, current, policy, early, pending, ordinary, refused, staged>>
Boot(v, fits) == /\ staged = 0 /\ v \in 1..latest /\ policy' = v
                 /\ refused' = (~fits /\ v # latest)
                 /\ current' = IF refused' THEN 0 ELSE IF Fault = "rollback" THEN v ELSE latest
                 /\ early' = v /\ pending' = (early' # latest)
                 /\ ordinary' = ~(refused' /\ Fault = "all")
                 /\ UNCHANGED <<latest, retired, staged>>
\* A different checkout signs a newer configuration while its document is stale.
\* Equal or older plans do not prevent the closure advancing a different document.
Switch(plan, doc) == /\ staged = 0 /\ plan \in 1..3 /\ doc \in 1..3
                     /\ policy' = plan /\ latest' = IF latest > doc THEN latest ELSE doc
                     /\ current' = latest' /\ early' = doc /\ pending' = (doc # latest')
                     /\ refused' = FALSE /\ UNCHANGED <<staged, retired>>
                     /\ ordinary' = ~(Fault = "stale" /\ plan > policy /\ doc < latest)
Next == Stage \/ Interrupt \/ Commit \/ Retire \/ (\E v \in 1..3, fits \in BOOLEAN : Boot(v, fits))
        \/ (\E plan, doc \in 1..3 : Switch(plan, doc))
Safe == /\ (current # 0 => current >= retired)
        /\ (refused <=> current = 0) /\ ordinary
        /\ (early # latest => pending)
=============================================================================
