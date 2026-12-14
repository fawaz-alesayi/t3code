import {
  BearerConnectionProfile,
  BearerConnectionRegistration,
  BearerConnectionTarget,
  ConnectionBlockedError,
  DpopConnectionCredential,
  EnvironmentRegistry,
  orchestrationProtocolCompatibilityError,
} from "@t3tools/client-runtime/connection";
import {
  deriveWsBaseUrl,
  fetchRemoteEnvironmentDescriptor,
} from "@t3tools/client-runtime/environment";
import { ManagedRelay } from "@t3tools/client-runtime/relay";
import { createRuntimeCommand } from "@t3tools/client-runtime/state/runtime";
import type { EnvironmentId } from "@t3tools/contracts";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as SubscriptionRef from "effect/SubscriptionRef";
import { requireOptionalNativeModule } from "expo";
import { connectionAtomRuntime } from "./runtime";

export type ServerOffer = {
  readonly id: string;
  readonly environmentId: EnvironmentId;
  readonly label: string;
  readonly host: string;
  readonly port: string;
};

export const serverPairing = requireOptionalNativeModule<{
  listen(): Promise<ServerOffer>;
  cancel(): Promise<void>;
  accept(id: string, proof: string): Promise<{ accessToken: string; lifetime: string }>;
  complete(id: string, saved: boolean): Promise<void>;
}>("T3ServerPairing");

export const acceptServerPairing = createRuntimeCommand(connectionAtomRuntime, {
  label: "mobile:connection:accept-server-pairing",
  execute: Effect.fn("ServerPairing.accept")(function* (offer: ServerOffer) {
    if (!serverPairing) return false;
    const { environmentId, host: httpBaseUrl } = offer;
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    if ((yield* SubscriptionRef.get(registry.entries)).has(environmentId)) return false;
    const descriptor = yield* fetchRemoteEnvironmentDescriptor({ httpBaseUrl, timeoutMs: 6000 });
    if (
      descriptor.environmentId !== environmentId ||
      !descriptor.capabilities.accessTokenRenewal ||
      orchestrationProtocolCompatibilityError(descriptor)
    )
      return false;

    // The Mac redeems its one-use grant on loopback. Only the phone can use the resulting session.
    const signer = yield* ManagedRelay.ManagedRelayDpopSigner;
    const proof = yield* signer.createProof({
      method: "POST",
      url: `http://127.0.0.1:${offer.port}/oauth/token`,
    });
    const session = yield* Effect.tryPromise({
      try: () => serverPairing.accept(offer.id, proof),
      catch: () =>
        new ConnectionBlockedError({ reason: "authentication", detail: "Server pairing failed" }),
    });
    const connectionId = `bearer:${environmentId}:${new URL(httpBaseUrl).origin}`;
    const registration = new BearerConnectionRegistration({
      target: new BearerConnectionTarget({ environmentId, connectionId, label: offer.label }),
      profile: new BearerConnectionProfile({
        environmentId,
        connectionId,
        label: offer.label,
        httpBaseUrl,
        wsBaseUrl: deriveWsBaseUrl(httpBaseUrl),
      }),
      credential: new DpopConnectionCredential({
        accessToken: session.accessToken,
        expiresAtEpochMs: (yield* Clock.currentTimeMillis) + Number(session.lifetime) * 1000,
      }),
    });
    if (!(yield* registry.register(registration, { knownAddressOnly: true }))) return false;
    yield* registry.setCompatibility(environmentId, null);
    yield* registry.setEnabled(environmentId, true);
    return true;
  }),
});
