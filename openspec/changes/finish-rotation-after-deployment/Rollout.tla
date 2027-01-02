--------------------------- MODULE Rollout ---------------------------
\* Extends Rotation.tla at retained; see design.md and service_rotation/.
\* Two machines, one copy, one checkout lock, one waiting interval.
\* Unlimited retries. No concurrent edits during an uninterrupted final
\* read and revoke. A failed run releases the lock before the next read.
\* The service checks and promotes as in Rotation; secret bytes are omitted.
CONSTANT Fault
VARIABLES online, installed, applied, copied, confirmed, elapsed, phase, bad
vars == <<online, installed, applied, copied, confirmed, elapsed, phase, bad>>
Hosts == {1, 2}
Ready == online = Hosts /\ applied = Hosts /\ installed = Hosts /\ copied
Init == /\ online \in SUBSET Hosts /\ installed = {} /\ applied = {}
        /\ copied = FALSE /\ confirmed = FALSE /\ elapsed = FALSE
        /\ phase = "idle" /\ bad = FALSE
\* Losing a generation or copy invalidates the wait even if replaced later.
Drift == /\ phase = "idle"
         /\ \/ /\ online' \in SUBSET Hosts
               /\ UNCHANGED <<installed, applied, copied, confirmed, elapsed>>
            \/ /\ \E h \in installed : /\ installed' = installed \ {h}
                                       /\ applied' = applied \ {h}
               /\ confirmed' = FALSE /\ elapsed' = FALSE /\ UNCHANGED <<online, copied>>
            \/ /\ copied' = FALSE /\ confirmed' = FALSE /\ elapsed' = FALSE
               /\ UNCHANGED <<online, installed, applied>>
         /\ UNCHANGED <<phase, bad>>
Copy == /\ phase = "idle" /\ ~copied /\ copied' = TRUE
        /\ UNCHANGED <<online, installed, applied, confirmed, elapsed, phase, bad>>
Deploy == /\ phase = "idle" /\ copied
          /\ \E h \in online \ installed : installed' = installed \cup {h}
          /\ UNCHANGED <<online, applied, copied, confirmed, elapsed, phase, bad>>
Apply == /\ phase = "idle"
         /\ \E h \in (online \cap installed) \ applied : applied' = applied \cup {h}
         /\ UNCHANGED <<online, installed, copied, confirmed, elapsed, phase, bad>>
Confirm == /\ phase = "idle" /\ Ready /\ ~confirmed /\ confirmed' = TRUE
           /\ UNCHANGED <<online, installed, applied, copied, elapsed, phase, bad>>
Tick == /\ confirmed /\ elapsed' = TRUE
        /\ UNCHANGED <<online, installed, applied, copied, confirmed, phase, bad>>
Observe == /\ phase = "idle" /\ confirmed /\ (elapsed \/ Fault = "early")
           /\ (Ready \/ Fault = "stale") /\ phase' = "checked"
           /\ UNCHANGED <<online, installed, applied, copied, confirmed, elapsed, bad>>
Crash == /\ phase = "checked" /\ phase' = "idle"
         /\ UNCHANGED <<online, installed, applied, copied, confirmed, elapsed, bad>>
Revoke == /\ phase = "checked" /\ Fault # "stall" /\ phase' = "retired"
          /\ bad' = ~(Ready /\ elapsed /\ confirmed)
          /\ UNCHANGED <<online, installed, applied, copied, confirmed, elapsed>>
Done == /\ phase = "retired" /\ UNCHANGED vars
Advance == Copy \/ Deploy \/ Apply \/ Confirm \/ Tick \/ Observe \/ Revoke \/ Done
Next == Drift \/ Crash \/ Advance
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance) /\ WF_vars(Observe) /\ WF_vars(Revoke)
\* The service must not revoke before the last confirmation and grace period.
Safe == ~bad
\* Once reachable and stable, continued retries must finish the rotation.
Finish == (<>[](online = Hosts) /\ <>[][~Drift /\ ~Crash]_vars) => <>(phase = "retired")
=======================================================================
