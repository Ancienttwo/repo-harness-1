import { computed, openUrl, Text, type JSX } from "nsh";
import { TOOL_CATALOG, type ToolKind } from "@rh/core/tools/catalog";
import { t } from "../i18n";
import {
  Badge,
  Card,
  CardHeader,
  CardTitle,
  Empty,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
  Icon,
  Item,
  ItemActions,
  ItemContent,
  ItemGroup,
  ItemTitle,
} from "../ui";

function EmptyTier() {
  return (
    <Empty>
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <Icon name="wrench" class="text-muted-foreground" />
        </EmptyMedia>
        <EmptyTitle>{t("tools.skills.emptyTier")}</EmptyTitle>
      </EmptyHeader>
    </Empty>
  );
}

/** A catalog group's card: its title, the count beside it, then its rows. */
function GroupCard(props: { readonly kind: ToolKind; readonly count: number; readonly children?: JSX.Element }) {
  return (
    <Card size="sm">
      <CardHeader class="flex-row items-center justify-between gap-3">
        <CardTitle>{t(`tools.group.${props.kind}`)}</CardTitle>
        <Badge variant="secondary">{String(props.count)}</Badge>
      </CardHeader>
      <If when={props.count > 0} else={<EmptyTier />}>
        {props.children}
      </If>
    </Card>
  );
}

/** The tool catalog entries of one kind. A row opens the tool's upstream page in the browser. */
export function ToolGroup(props: { readonly kind: ToolKind }) {
  const entries = computed(() => TOOL_CATALOG.tools.filter((entry) => entry.kind === props.kind));
  return (
    <GroupCard kind={props.kind} count={entries().length}>
      <ItemGroup>
        <Each of={entries()} key={(tool) => tool.id}>
          {(tool) => (
            <Item
              size="sm"
              testID={`tool-row-${tool().id}`}
              onPress={() => {
                void openUrl(tool().url).catch(() => {});
              }}
            >
              <ItemContent class="gap-0.5">
                <ItemTitle>{tool().name}</ItemTitle>
                <Text class="text-xs text-muted-foreground">{t(`tools.category.${tool().category}`)}</Text>
              </ItemContent>
              <ItemActions>
                <Text class="text-xs text-muted-foreground">{tool().license ?? t("tools.licenseUnknown")}</Text>
                <Icon name="external-link" class="size-3 text-muted-foreground" />
              </ItemActions>
            </Item>
          )}
        </Each>
      </ItemGroup>
    </GroupCard>
  );
}
