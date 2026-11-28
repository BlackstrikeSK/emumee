# Frozen Shell32 administrator query

The Shell32 query reads the configured `user_is_admin` persona field.
An older persona without the field keeps the ordinary-user default. Both
the named import and ordinal 680 are exercised on x86 and x64 with a
default, ordinary and administrator persona. The controls check the
result and preserved last error against the frozen Shell32 callback.

In the same guest execution, token elevation, administrator membership,
group count and privilege count follow the configured persona. Closing
the token succeeds and a later information request reports an invalid
handle. These checks establish the consistency of the query in the
modeled token context. The closure claims cover the four Shell32
identities.
