export const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

type Child = Node | string | null | undefined | false;
type Props = {
  class?: string;
  title?: string;
  href?: string;
  type?: string;
  style?: Record<string, string>;
  onclick?: () => void;
};

// The JSX factory: builds DOM nodes directly. Text is always set as text, never HTML.
export function h<P>(
  tag: string | ((props: P) => HTMLElement),
  props: P | null,
  ...children: (Child | Child[])[]
): HTMLElement {
  if (typeof tag === 'function') return tag((props ?? {}) as P);
  const node = document.createElement(tag);
  const { style = {}, onclick, ...attributes } = (props ?? {}) as Props;
  for (const [name, value] of Object.entries(style)) node.style.setProperty(name, value);
  if (onclick) node.addEventListener('click', onclick);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(
    ...(children.flat().filter(child => child instanceof Node || Boolean(child)) as Node[])
  );
  return node;
}

export declare namespace h {
  namespace JSX {
    type Element = HTMLElement;
    type IntrinsicElements = Record<string, Props & { children?: unknown }>;
    interface ElementChildrenAttribute {
      children: unknown;
    }
  }
}
