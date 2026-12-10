import { effect, Text, View } from "nsh";
import { createSnapshotLoader } from "../api/observation";
import { hcRepairCommands } from "../api/hc-repair";
import { fetchRuntimeOverlay } from "../api/reads";
import {
  unavailableRuntimeOverlay,
  type RuntimeOverlay,
} from "@rh/core/operator/runtime-status";
import { formatRelativeAge, t, type OperatorMessageKey } from "../i18n";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Popover,
  StatusIcon,
  type BadgeVariant,
  type StatusTone,
} from "../ui";
import { CommandLine } from "../components/CommandLine";

export interface RuntimeBadgesProps {
  readonly origin: string | null;
  readonly refreshTick: number;
  readonly initialOverlay?: RuntimeOverlay;
  readonly now?: number;
}

type RuntimeHealth = "failed" | "unavailable" | "ready";

const HEALTH_TONE: Readonly<Record<RuntimeHealth, StatusTone>> = {
  failed: "destructive",
  unavailable: "warning",
  ready: "success",
};

const HEALTH_BADGE: Readonly<Record<RuntimeHealth, BadgeVariant>> = {
  failed: "danger",
  unavailable: "warning",
  ready: "success",
};

const HEALTH_TEXT: Readonly<Record<RuntimeHealth, OperatorMessageKey>> = {
  failed: "runtimeObservation.refreshFailed",
  unavailable: "runtimeObservation.unavailable",
  ready: "runtimeObservation.readOnly",
};

/** The title bar's runtime status: one compact trigger; its popover holds the observation details and the hc repair. */
export function RuntimeBadges(props: RuntimeBadgesProps) {
  const loader = createSnapshotLoader((signal) => fetchRuntimeOverlay(props.origin!, signal));

  effect(() => {
    const o = props.origin;
    const tick = props.refreshTick;
    if (o) {
      void loader.load(`${o}:${tick}`);
    }
  });

  const overlay = () => props.initialOverlay ?? loader.data() ?? unavailableRuntimeOverlay();
  const health = (): RuntimeHealth =>
    !props.initialOverlay && loader.error() !== null
      ? "failed"
      : overlay().status === "unavailable"
        ? "unavailable"
        : "ready";
  const now = () => props.now ?? Date.now();

  return (
    <Popover
      testID="header-runtime-popover"
      placement="bottom"
      align="end"
      class="w-96"
      trigger={
        <Button
          testID="header-runtime"
          variant="ghost"
          size="sm"
          accessibilityLabel={t(HEALTH_TEXT[health()])}
        >
          <StatusIcon tone={HEALTH_TONE[health()]} />
          {t("runtimeObservation.label")}
        </Button>
      }
    >
      <View class="flex-row flex-wrap items-center justify-between gap-2">
        <Text class="text-sm font-medium text-strong">{t("runtimeNative.heading")}</Text>
        <Badge variant={HEALTH_BADGE[health()]}>{t(HEALTH_TEXT[health()])}</Badge>
      </View>

      <Text class="text-xs text-muted-foreground">{t("runtimeNative.boundary")}</Text>

      <If when={overlay().reason?.code === "hc_version_mismatch"}>
        {() => {
          const reason = overlay().reason;
          if (!reason || reason.code !== "hc_version_mismatch") return null;
          return (
            <Alert variant="warning">
              <AlertTitle>
                {t("runtimeObservation.reason.hc_version_mismatch", {
                  version: reason.actual.version,
                  min: reason.expected.min_version,
                })}
              </AlertTitle>
              <AlertDescription>
                <View class="gap-1.5 pt-1">
                  <Each of={hcRepairCommands(reason.expected.min_version)} key={(cmd) => cmd}>
                    {(cmd) => <CommandLine command={cmd()} />}
                  </Each>
                </View>
              </AlertDescription>
            </Alert>
          );
        }}
      </If>

      <View class="flex-row flex-wrap items-center gap-3">
        <Text class="text-xs text-muted-foreground">
          {t("runtimeObservation.unclaimed", { count: overlay().unclaimed })}
        </Text>
        <If when={overlay().observed_at}>
          {(at) => <Text class="text-xs text-muted-foreground">{formatRelativeAge(at(), now())}</Text>}
        </If>
      </View>
    </Popover>
  );
}
