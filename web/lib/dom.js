export const $ = id => document.getElementById(id);

const isAbsent = value => value === null || value === undefined || value === false;

function setStyle(node, style) {
  for (const [prop, value] of Object.entries(style)) {
    if (prop.startsWith('--')) node.style.setProperty(prop, value);
    else node.style[prop] = value;
  }
}

// h('div', {class, style, onclick, ...}, ...children). Text is always set as text, never HTML.
export function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (isAbsent(value)) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key === 'style') setStyle(node, value);
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  node.append(...children.filter(child => !isAbsent(child)));
  return node;
}
