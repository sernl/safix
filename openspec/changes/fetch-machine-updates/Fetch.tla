------------------------------ MODULE Fetch ---------------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Fault
\* Versions 2 and 3 share parent 1, not each other's authority.
Versions == {0, 1, 2, 3}
Descends(old, new) == old = new \/ old = 0 \/ (old = 1 /\ new \in {2,3})
Clients == {"fetch", "deploy"}
VARIABLES queue, held, phase, selected, visible, trust, accepted
vars == <<queue, held, phase, selected, visible, trust, accepted>>
Init == /\ queue = [c \in Clients |-> 4]
        /\ held = "none" /\ phase = "idle"
        /\ selected = 1 /\ visible = 1 /\ trust = 1 /\ accepted = {1}
Download(c, v) == /\ queue[c] = 4
                  /\ queue' = [queue EXCEPT ![c] = v]
                  /\ UNCHANGED <<held, phase, selected, visible, trust, accepted>>
Verify(c) == /\ held = "none" /\ queue[c] \in Versions
             /\ Descends(trust, queue[c]) \/ Fault = "rewind"
                \/ (Fault = "fork" /\ trust = 2 /\ queue[c] = 3)
             /\ held' = c /\ phase' = "verified"
             /\ UNCHANGED <<queue, selected, visible, trust, accepted>>
Publish == /\ phase = "verified" /\ phase' = "published"
           /\ visible' = queue[held]
           /\ trust' = IF Fault = "early" THEN visible' ELSE trust
           /\ UNCHANGED <<queue, held, selected, accepted>>
Finish(commit) == /\ held \in Clients /\ (commit => phase = "published")
                  /\ held' = "none" /\ phase' = "idle"
                  /\ selected' = IF commit THEN visible ELSE selected
                  /\ trust' = IF commit THEN visible ELSE trust
                  /\ visible' = selected'
                  /\ accepted' = accepted \cup {selected'}
                  /\ queue' = [queue EXCEPT ![held] = 4]
Discard(c) == /\ held # c /\ queue[c] # 4
              /\ queue' = [queue EXCEPT ![c] = 4]
              /\ UNCHANGED <<held, phase, selected, visible, trust, accepted>>
Next == Publish \/ Finish(TRUE) \/ Finish(FALSE)
        \/ (\E c \in Clients : Verify(c) \/ Discard(c) \/ (\E v \in Versions : Download(c,v)))
Safe == /\ selected = trust /\ (phase = "idle" => visible = selected)
        /\ \A old \in accepted : Descends(old, trust)
=============================================================================
