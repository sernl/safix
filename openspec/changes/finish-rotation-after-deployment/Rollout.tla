--------------------------- MODULE Rollout ---------------------------
\* Extends Rotation.tla at retained; see design.md and service_rotation/.
\* Two machines, a possible personal store, one copy and one waiting interval.
\* Unlimited retries. No concurrent edits during an uninterrupted final
\* read and revoke. A failed run releases the lock before the next read.
\* The service checks and promotes as in Rotation; secret bytes are omitted.
CONSTANT Fault
VARIABLES online, installed, applied, copied, confirmed, elapsed, phase, bad, personal, unrelated
vars == <<online, installed, applied, copied, confirmed, elapsed, phase, bad, personal, unrelated>>
Hosts == {1, 2}
Eligible == ~personal \/ Fault = "personal"
\* An earlier boot can leave apparently complete but unusable evidence.
OldBoot == confirmed = "oldBoot"
Ready == online = Hosts /\ applied = Hosts /\ installed = Hosts /\ copied /\ ~OldBoot
Init == /\ online \in SUBSET Hosts /\ installed = {} /\ applied = {}
        /\ copied = FALSE /\ confirmed = "none" /\ elapsed = FALSE
        /\ personal \in BOOLEAN /\ unrelated = FALSE
        /\ phase = "idle" /\ bad = FALSE
\* An outage conceals but does not change continuous installation.
\* A rollback breaks continuity even when followed by the same deployment.
Drift == /\ phase = "idle"
         /\ \/ /\ online' \in SUBSET Hosts
               /\ UNCHANGED <<installed, applied, copied, confirmed, elapsed>>
            \/ /\ \E h \in installed : /\ installed' = installed \ {h}
                                       /\ applied' = applied \ {h}
               /\ confirmed' = IF confirmed = "none" THEN "none" ELSE "stale"
               /\ UNCHANGED <<elapsed, online, copied>>
            \/ /\ confirmed = "current" /\ confirmed' = "oldBoot"
               /\ UNCHANGED <<elapsed, online, copied, installed, applied>>
            \/ /\ copied' = FALSE /\ confirmed' = "none" /\ elapsed' = FALSE
               /\ UNCHANGED <<online, installed, applied>>
         /\ UNCHANGED <<phase, bad, personal, unrelated>>
Reboot == /\ phase = "idle" /\ unrelated' = ~unrelated
          /\ UNCHANGED <<online, installed, applied, copied, phase, bad, personal, confirmed, elapsed>>
Repair == /\ phase = "idle" /\ OldBoot /\ online = Hosts
          /\ confirmed' = "stale"
          /\ UNCHANGED <<online, installed, applied, copied, elapsed, phase, bad>>
Copy == /\ phase = "idle" /\ ~copied /\ copied' = TRUE
        /\ UNCHANGED <<online, installed, applied, confirmed, elapsed, phase, bad>>
Deploy == /\ phase = "idle" /\ copied
          /\ \E h \in online \ installed : installed' = installed \cup {h}
          /\ UNCHANGED <<online, applied, copied, confirmed, elapsed, phase, bad>>
Apply == /\ phase = "idle"
         /\ \E h \in (online \cap installed) \ applied : applied' = applied \cup {h}
         /\ UNCHANGED <<online, installed, copied, confirmed, elapsed, phase, bad>>
Confirm == /\ phase = "idle" /\ Ready /\ Eligible /\ confirmed # "current"
           /\ confirmed' = "current" /\ elapsed' = FALSE
           /\ UNCHANGED <<online, installed, applied, copied, phase, bad>>
Tick == /\ confirmed # "none" /\ elapsed' = TRUE
        /\ UNCHANGED <<online, installed, applied, copied, confirmed, phase, bad>>
Observe == /\ phase = "idle" /\ Eligible /\ (elapsed \/ Fault = "early")
           /\ \/ /\ (confirmed = "current" \/ (Fault = "digest" /\ confirmed = "stale"))
                 /\ (Ready \/ Fault = "stale")
              \/ /\ Fault = "receipt" /\ OldBoot /\ online = Hosts
           /\ phase' = "checked"
           /\ UNCHANGED <<online, installed, applied, copied, confirmed, elapsed, bad>>
Crash == /\ phase = "checked" /\ phase' = "idle"
         /\ UNCHANGED <<online, installed, applied, copied, confirmed, elapsed, bad>>
Revoke == /\ phase = "checked" /\ Fault # "stall" /\ phase' = "retired"
          /\ bad' = ~(Ready /\ elapsed /\ confirmed = "current" /\ ~personal)
          /\ UNCHANGED <<online, installed, applied, copied, confirmed, elapsed>>
Done == /\ phase = "retired" /\ UNCHANGED vars
Step == Copy \/ Deploy \/ Apply \/ Repair \/ Confirm \/ Tick \/ Observe \/ Revoke \/ Done
Advance == Step /\ UNCHANGED <<personal, unrelated>>
Next == Drift \/ Reboot \/ (Crash /\ UNCHANGED <<personal, unrelated>>) \/ Advance
Spec == Init /\ [][Next]_vars /\ WF_vars(Advance) /\ WF_vars(Observe /\ Advance) /\ WF_vars(Revoke /\ Advance)
\* The service must not revoke before the last confirmation and grace period.
Safe == ~bad
\* Once reachable and stable, continued retries must finish the rotation.
Finish == (~personal /\ <>[](online = Hosts) /\ <>[][~Drift /\ ~Crash]_vars) => <>(phase = "retired")
=======================================================================
