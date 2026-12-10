package enrollment

// brokerRootKeys are the broker root public keys this build trusts (#632),
// comma-separated base64url (raw, unpadded) Ed25519 keys. A self-service
// enrollment (an installer's file name or tag, or a typed code) goes ahead
// only with a console that one of these brokers has attested.
//
// Empty in the source tree, so a build from source trusts no broker and
// does no self-service enrollment; the admin channels work in every build.
// The release workflow writes the official builds' roots from the
// repository variable SENTINELGO_BROKER_ROOTS before it builds:
//
//	go run ./scripts/broker roots -keys "$SENTINELGO_BROKER_ROOTS" -out internal/enrollment/brokerroots.go
//
// A fork that runs its own broker (any Compliance-OS can) builds with its
// own roots the same way. Compiled in, never read from config: a value can
// be changed back, a constant can't.
const brokerRootKeys = ""
