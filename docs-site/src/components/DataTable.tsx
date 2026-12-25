import type { JSX } from 'solid-js';

interface DataTableProps {
  id: string;
  caption: string;
  children: JSX.Element;
  dense?: boolean;
}

export function DataTable(props: DataTableProps) {
  return (
    <div
      class="table-wrapper"
      classList={{ dense: Boolean(props.dense) }}
      tabindex="0"
      role="region"
      aria-labelledby={props.id}
    >
      <table class="doc-table">
        <caption id={props.id} class="sr-only">
          {props.caption}
        </caption>
        {props.children}
      </table>
    </div>
  );
}
