---------------------------- MODULE Named -------------------------------
\* An invocation can stop after any transition. The next named invocation
\* gets a new choice from actual delivery state, not a cached cursor.
CONSTANT Fault
VARIABLES open, copied, installed, reachable, due, bad
vars == <<open, copied, installed, reachable, due, bad>>
Current == copied /\ installed /\ reachable
Init == /\ open \in BOOLEAN /\ copied \in BOOLEAN /\ installed \in BOOLEAN
        /\ reachable \in BOOLEAN /\ due \in BOOLEAN /\ bad = FALSE
Mint == /\ ~open /\ (Current \/ Fault = "remint")
        /\ open' = TRUE /\ due' = FALSE /\ bad' = ~Current
        /\ UNCHANGED <<copied, installed, reachable>>
Promote == /\ open /\ open' \in BOOLEAN /\ copied' = FALSE /\ installed' = FALSE
           /\ UNCHANGED <<due, bad, reachable>>
Deliver == /\ ~Current /\ copied' = TRUE /\ installed' = reachable
           /\ UNCHANGED <<open, due, bad, reachable>>
Finish == /\ Current /\ open /\ open' = FALSE
          /\ UNCHANGED <<copied, installed, reachable, due, bad>>
Reach == /\ reachable' \in BOOLEAN /\ UNCHANGED <<open, copied, installed, due, bad>>
Next == Mint \/ Promote \/ Deliver \/ Finish \/ Reach
Spec == Init /\ [][Next]_vars
Safe == ~bad
============================================================================
