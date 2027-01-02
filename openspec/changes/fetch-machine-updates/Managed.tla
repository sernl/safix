---------------------------- MODULE Managed ----------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES latest, current, policy, retired, early, pending, ordinary, refused, staged
VARIABLES acceptedY, savedY, installedY
extra == <<acceptedY, savedY, installedY>>
vars == <<latest, current, policy, retired, early, pending, ordinary, refused, staged, extra>>
\* Only systems from generation two onwards consume Y.
ActivateY(plan) == /\ acceptedY' = IF plan >= 2 /\ acceptedY = 0 THEN 1 ELSE acceptedY
                   /\ savedY' = IF plan = 1 /\ Fault = "discard" THEN 0 ELSE savedY
                   /\ installedY' = IF plan = 1 THEN 0 ELSE IF savedY' = 0 THEN 1 ELSE savedY'
RotateY == /\ staged = 0 /\ policy >= 2 /\ acceptedY = 1
           /\ acceptedY' = 2 /\ savedY' = 2 /\ installedY' = 2
           /\ UNCHANGED <<latest, current, policy, retired, early, pending, ordinary, refused, staged>>
Init == /\ latest = 1 /\ current = 1 /\ policy = 1 /\ retired = 0
        /\ early = 1 /\ pending = FALSE /\ ordinary = TRUE /\ refused = FALSE
        /\ staged = 0
        /\ acceptedY = 0 /\ savedY = 0 /\ installedY = 0
\* Document versions 1 -> 2 -> 3. Ordinary is an independent, unchanged service.
\* A third document has both a service consumer and an early consumer.
Stage == /\ staged = 0 /\ latest < 3 /\ staged' = latest + 1
         /\ UNCHANGED extra
         /\ UNCHANGED <<latest, current, policy, retired, early, pending, ordinary, refused>>
Interrupt == /\ staged # 0 /\ staged' = 0
             /\ UNCHANGED extra
             /\ UNCHANGED <<latest, current, policy, retired, early, pending, ordinary, refused>>
Commit == /\ staged # 0 /\ staged' = 0 /\ latest' = staged
          /\ UNCHANGED extra
          /\ current' = staged /\ refused' = FALSE
          /\ pending' = (Fault # "mixed" /\ early # staged)
          /\ UNCHANGED <<policy, retired, early, ordinary>>
Retire == /\ staged = 0 /\ current > retired /\ retired' = current
          /\ UNCHANGED extra
          /\ UNCHANGED <<latest, current, policy, early, pending, ordinary, refused, staged>>
Boot(v, fits) == /\ staged = 0 /\ v \in 1..latest /\ policy' = v
                 /\ ActivateY(v)
                 /\ refused' = (~fits /\ v # latest)
                 /\ current' = IF refused' THEN 0 ELSE IF Fault = "rollback" THEN v ELSE latest
                 /\ early' = v /\ pending' = (early' # latest)
                 /\ ordinary' = ~(refused' /\ Fault = "all")
                 /\ UNCHANGED <<latest, retired, staged>>
\* A different checkout signs a newer configuration while its document is stale.
\* Equal or older plans do not prevent the closure advancing a different document.
Switch(plan, doc) == /\ staged = 0 /\ plan \in 1..3 /\ doc \in 1..3
                     /\ ActivateY(plan)
                     /\ policy' = plan /\ latest' = IF latest > doc THEN latest ELSE doc
                     /\ current' = latest' /\ early' = doc /\ pending' = (doc # latest')
                     /\ refused' = FALSE /\ UNCHANGED <<staged, retired>>
                     /\ ordinary' = ~(Fault = "stale" /\ plan > policy /\ doc < latest)
Next == Stage \/ Interrupt \/ Commit \/ Retire \/ (\E v \in 1..3, fits \in BOOLEAN : Boot(v, fits))
        \/ (\E plan, doc \in 1..3 : Switch(plan, doc))
        \/ RotateY
Safe == /\ (current # 0 => current >= retired)
        /\ (refused <=> current = 0) /\ ordinary
        /\ (early # latest => pending)
        /\ installedY = (IF policy >= 2 THEN acceptedY ELSE 0)
=============================================================================
