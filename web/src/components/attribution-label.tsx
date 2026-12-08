import { type Attribution, attributionText } from "@/lib/task-attribution";
import { cn } from "@/lib/utils";

// AttributionLabel shows who did something: a person's name as it is, an automated source or an
// unknown one muted and italic so it is never read as a person.
export function AttributionLabel({ value, className }: { readonly value: Attribution; readonly className?: string }) {
  const text = attributionText(value);
  if (value.kind === "person") {
    return (
      <span className={cn("truncate", className)} title={text}>
        {text}
      </span>
    );
  }
  return <span className={cn("truncate text-muted-foreground italic", className)}>{text}</span>;
}
