import { useNavigation } from "@react-navigation/native";
import { AsyncResult } from "effect/reactivity";
import { useGT } from "gt-react-native";
import { useEffect, useRef, useState } from "react";
import { AppState, Linking, View } from "react-native";
import { AppText as Text } from "../../components/ui/AppText";
import { Button } from "../../components/ui/Button";
import { ListRow } from "../../components/ui/ListRow";
import {
  acceptServerPairing,
  serverPairing,
  type ServerOffer,
} from "../../connection/serverPairing";
import { useAtomCommand } from "../../state/use-atom-command";

type Status =
  | "waiting"
  | "network"
  | "not_enrolled"
  | "expired"
  | "failed"
  | "connecting"
  | ServerOffer;

export function ServerPairingButton(props: { onPress: () => void }) {
  const gt = useGT();
  if (!serverPairing) return null;
  return (
    <View className="overflow-hidden rounded-[26px] border-continuous">
      <ListRow
        icon="desktopcomputer"
        label={gt`Pair via server request`}
        description={gt`Local network or Tailscale`}
        onPress={props.onPress}
      />
    </View>
  );
}

export function ServerPairing(props: { onCancel: () => void; onPaired: () => void }) {
  const gt = useGT();
  const navigation = useNavigation();
  const accept = useAtomCommand(acceptServerPairing, { reportFailure: false });
  const [status, setStatus] = useState<Status>("waiting");
  const active = useRef(false);
  const submitting = useRef(false);
  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- scope the native Bonjour listener to this foreground screen
  useEffect(() => {
    if (!navigation.isFocused() || !serverPairing) return;
    const native = serverPairing;
    const controller = new AbortController();
    active.current = true;
    const stop = () => {
      active.current = false;
      controller.abort();
      void native.cancel();
    };
    const expired = () => {
      if (active.current && !submitting.current) {
        stop();
        setStatus("expired");
      }
    };
    const timer = setTimeout(expired, 90000);
    const leave = () => {
      stop();
      setStatus("expired");
    };
    const unsubscribe = navigation.addListener("blur", leave);
    const subscription = AppState.addEventListener("change", (state) => {
      if (state === "background") leave();
    });
    void native.listen().then(
      (offer) => {
        if (!controller.signal.aborted) setStatus(offer);
      },
      (error: { code?: string }) => {
        if (controller.signal.aborted) return;
        clearTimeout(timer);
        setStatus(
          error.code === "not_enrolled" || error.code === "expired" ? error.code : "network",
        );
      },
    );
    return () => {
      unsubscribe();
      subscription.remove();
      clearTimeout(timer);
      stop();
    };
  }, [navigation]);

  const approve = async (offer: ServerOffer) => {
    if (!active.current || submitting.current) return;
    submitting.current = true;
    setStatus("connecting");
    const result = await accept(offer);
    const saved = AsyncResult.isSuccess(result) && result.value;
    await serverPairing?.complete(offer.id, saved);
    if (!active.current) return;
    if (saved) props.onPaired();
    else {
      void serverPairing?.cancel();
      setStatus("failed");
    }
  };

  const offer = typeof status === "object" ? status : null;
  return (
    <View className="gap-4 rounded-[26px] bg-grouped-card p-5">
      <Text className="text-lg font-t3-medium text-foreground" accessibilityLiveRegion="polite">
        {offer
          ? offer.label
          : status === "waiting"
            ? gt`Waiting for a server request…`
            : status === "connecting"
              ? gt({ context: "connection status" })`Connecting`
              : gt`Pairing stopped`}
      </Text>
      {offer ? (
        <Text className="text-sm text-foreground-muted" selectable>
          {offer.host}
        </Text>
      ) : null}
      <Text className="text-base text-foreground-muted">
        {offer
          ? gt`Accept only if you requested access to this server. This phone will be able to run agents and terminals on it.`
          : status === "waiting"
            ? gt`Ask your Mac to send a pairing request. Keep this screen open for up to 90 seconds.`
            : status === "network"
              ? gt`Allow Local Network access in Settings, then try again.`
              : status === "not_enrolled"
                ? gt`Enroll this iPhone from your Mac first, or scan a QR code instead.`
                : status === "expired"
                  ? gt`The pairing window closed. Start a new request.`
                  : status === "failed"
                    ? gt`Check the server address, network access, and whether this environment is already saved.`
                    : null}
      </Text>
      {offer ? (
        <Button label={gt`Accept`} tone="primary" fullWidth onPress={() => void approve(offer)} />
      ) : null}
      {status === "network" || status === "waiting" ? (
        <Button
          label={gt`Open Settings`}
          tone="text"
          fullWidth
          onPress={() => void Linking.openSettings()}
        />
      ) : null}
      {status !== "connecting" ? (
        <Button fullWidth label={offer ? gt`Decline` : gt`Cancel`} onPress={props.onCancel} />
      ) : null}
    </View>
  );
}
