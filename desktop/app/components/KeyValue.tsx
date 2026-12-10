import { Text, View } from "nsh";
import { FONT_MONO } from "../theme/fonts";

/** A label and its value on one row: a record field, a digest. */
export function KeyValue(props: { readonly label: string; readonly value: string; readonly mono?: boolean }) {
  return (
    <View class="flex-row items-baseline justify-between gap-4">
      <Text class="text-sm text-muted-foreground">{props.label}</Text>
      <Text class="text-sm text-strong shrink" style={props.mono ? { fontFamily: FONT_MONO } : undefined}>
        {props.value}
      </Text>
    </View>
  );
}
