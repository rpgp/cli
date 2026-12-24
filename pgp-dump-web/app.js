// Links longer than this get cut off by some browsers and messengers.
const MAX_LINK_BYTES = 24_000;

// The page gets slow if it lays out more text than this.
const MAX_SHOWN_LENGTH = 100_000;

// The fields that hold encrypted data.
const LOCKED_LABEL = /^Encrypted( secret key)?$/;

const $ = (id) => document.getElementById(id);

/**
 * Shows only the lines of a long list that are on screen. All lines have the same height.
 *
 * `renderLine` returns the element for a line, and the line that the element starts at.
 */
class LineList {
  constructor(element, renderLine, afterRender = () => {}) {
    this.element = element;
    this.renderLine = renderLine;
    this.afterRender = afterRender;
    this.count = 0;
    this.spacer = document.createElement("div");
    this.spacer.className = "spacer";
    element.append(this.spacer);
    element.addEventListener("scroll", () => this.render());
    new ResizeObserver(() => this.render()).observe(element);
  }

  get lineHeight() {
    return parseFloat(getComputedStyle(this.element).lineHeight);
  }

  setCount(count) {
    this.count = count;
    this.spacer.style.height = `${count * this.lineHeight}px`;
    this.render();
  }

  render() {
    const { scrollTop, clientHeight } = this.element;
    const height = this.lineHeight;
    const first = Math.max(0, Math.floor(scrollTop / height) - 5);
    const last = Math.min(this.count, Math.ceil((scrollTop + clientHeight) / height) + 5);
    const elements = new Set();
    for (let index = first; index < last; index++) {
      const [element, start] = this.renderLine(index);
      element.style.top = `${start * height}px`;
      elements.add(element);
    }
    this.spacer.replaceChildren(...elements);
    this.afterRender();
  }

  /** Scrolls as little as needed, and leaves `margin` lines of context. */
  scrollTo(index, margin = 0) {
    const { scrollTop, clientHeight } = this.element;
    const height = this.lineHeight;
    const top = (index - margin) * height;
    const bottom = (index + 1 + margin) * height;
    if (top < scrollTop) {
      this.element.scrollTop = top;
    } else if (bottom > scrollTop + clientHeight) {
      this.element.scrollTop = Math.min(top, bottom - clientHeight);
    }
    this.render();
  }
}

let bindings;
let input = null;
let dump = null;
let rows = [];
let buffers = new Map();
/** The rows of the packets in each buffer. */
let packets = new Map();
/**
 * The lines of the tree, each with the index of its row. Part 0 is the row itself, and the parts
 * after it are the lines of its full value.
 */
let visible = [];
/** The elements that show full values, and how many lines they take, by the index of the row. */
let fullValues = new Map();
let selected = 0;
let hovered = null;
/** The bytes selected with the pointer, both ends included, and the column to copy them from. */
let picked = null;
/** The lines of the JSON, once something needs them. */
let jsonLines = null;
let selectedLine = 0;
/** The specifications that were loaded, by the names of their files. */
const documents = new Map();
/** The place that the specification is scrolled to. */
let shownSection = "";

const tree = new LineList($("tree"), renderTreeLine, markCutValues);
const json = new LineList($("json"), renderJsonLine);
const bytes = new LineList($("bytes"), renderBytes);

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function hasChildren(index) {
  return rows[index].next > index + 1;
}

function bufferOf(row) {
  if (!buffers.has(row.buffer)) {
    buffers.set(row.buffer, dump.buffer(row.buffer));
  }
  return buffers.get(row.buffer);
}

// The tree

/** Groups packets by what they are about, to give each group a color. */
function groupOf(row) {
  if (row.kind !== "packet") return "";
  if (/^(Public|Secret) (Key|Subkey)$/.test(row.label)) return "key";
  if (/Signature$/.test(row.label)) return "signature";
  if (/^User /.test(row.label)) return "identity";
  if (/(Encrypted|Data|Session Key)/.test(row.label)) return "message";
  return "";
}

function renderTreeLine(line) {
  const { index, part } = visible[line];
  return part === 0 ? [renderRow(index), line] : [fullValues.get(index).element, line - part + 1];
}

function renderRow(index) {
  const row = rows[index];
  const node = element("div", `row ${row.kind} ${groupOf(row)}`, "");
  node.id = `row-${index}`;
  node.dataset.index = index;
  node.style.setProperty("--depth", row.depth);
  node.role = "treeitem";
  node.ariaLevel = row.depth + 1;
  node.ariaSelected = index === selected;
  const isInFull = fullValues.has(index);
  const canOpen = hasChildren(index) || isInFull;
  // The digits of an open MPI are in the rows below it.
  const value = row.kind === "mpi" && row.open ? row.value.split("  ")[0] : row.value;
  if (canOpen) {
    node.ariaExpanded = isOpen(index);
  }
  node.append(
    element("span", "marker", canOpen ? (isOpen(index) ? "▾" : "▸") : ""),
    element("span", "label", row.label),
    element("span", "value", isInFull ? "" : value),
    element("span", "aside", row.aside),
  );
  return node;
}

function isOpen(index) {
  return hasChildren(index) ? rows[index].open : fullValues.has(index);
}

function isCut(node) {
  const value = node.querySelector(".value");
  return value.textContent.includes("…") || value.scrollWidth > value.clientWidth;
}

/** Lets values that do not fit be opened, which is only known once they are on the page. */
function markCutValues() {
  const nodes = [...$("tree").querySelectorAll(".row:not([aria-expanded])")];
  for (const node of nodes.filter(isCut)) {
    node.ariaExpanded = false;
    node.querySelector(".marker").textContent = "▸";
  }
}

function canOpen(index) {
  return hasChildren(index) || $(`row-${index}`)?.hasAttribute("aria-expanded");
}

function fullValue(index, limit) {
  const row = rows[index];
  return row.kind === "mpi-digits" ? hexOf(row.buffer, row.start, row.end) : dump.value(index, limit);
}

function renderFullValue(index) {
  const node = element("div", "full-value", "");
  const copyButton = element("button", "", "Copy");
  copyButton.addEventListener("click", () => {
    const value = fullValue(index, 0xffff_ffff);
    // Leaves out the quotes, or the number of bits in front of the digits.
    copy(rows[index].kind === "quote" ? value.slice(1, -1) : value.split("  ").at(-1), "Copied value.");
  });
  node.append(element("span", "", fullValue(index, MAX_SHOWN_LENGTH)), copyButton);
  node.style.setProperty("--depth", rows[index].depth);
  fullValues.set(index, { element: node, lines: 0 });
}

/** Finds out how many lines full values take, either all of them or only the new ones. */
function measureFullValues(isResized = false) {
  const height = tree.lineHeight;
  const values = [...fullValues.values()].filter((value) => isResized || value.lines === 0);
  values.forEach((value) => tree.spacer.append(value.element));
  values.forEach((value) => (value.lines = Math.ceil(value.element.offsetHeight / height)));
}

/** Opens or closes MPIs, and shows all of their digits. */
function setMpisOpen(indexes, open) {
  for (const index of indexes) {
    rows[index].open = open;
    for (let part = index + 1; open && part < rows[index].next; part++) {
      const isLong = rows[part].kind === "mpi-digits" && rows[part].value.length > 32;
      if (isLong && !fullValues.has(part)) renderFullValue(part);
    }
  }
  measureFullValues();
}

function mpis() {
  return [...rows.keys()].filter((index) => rows[index].kind === "mpi");
}

$("show-mpis").addEventListener("change", () => {
  const isShown = $("show-mpis").checked;
  setMpisOpen(mpis(), isShown);
  if (isShown) openAroundMpis();
  updateVisible();
  if (lineOf(selected) < 0) selected = ancestorsOf(selected).find((ancestor) => !rows[ancestor].open);
  select(selected);
});

function openAroundMpis() {
  const ancestors = [];
  rows.forEach((row, index) => {
    while (ancestors.length > 0 && ancestors.at(-1).next <= index) ancestors.pop();
    if (row.kind === "mpi") ancestors.forEach((ancestor) => (ancestor.open = true));
    ancestors.push(row);
  });
}

function updateVisible() {
  visible = [];
  let areAllOpen = true;
  for (let index = 0; index < rows.length; ) {
    visible.push({ index, part: 0 });
    for (let part = 1; part <= (fullValues.get(index)?.lines ?? 0); part++) {
      visible.push({ index, part });
    }
    areAllOpen &&= !hasChildren(index) || rows[index].open || rows[index].kind === "mpi";
    index = rows[index].open ? index + 1 : rows[index].next;
  }
  tree.setCount(visible.length);
  $("expand").textContent = areAllOpen ? "Collapse all" : "Expand all";
}

function setOpen(index, open) {
  if (rows[index].kind === "mpi") {
    setMpisOpen([index], open);
  } else if (hasChildren(index)) {
    rows[index].open = open;
  } else if (open) {
    renderFullValue(index);
    measureFullValues();
  } else {
    fullValues.delete(index);
  }
  updateVisible();
}

function lineOf(index) {
  return visible.findIndex((line) => line.index === index);
}

new ResizeObserver(() => {
  if (fullValues.size > 0) {
    measureFullValues(true);
    updateVisible();
  }
}).observe($("tree"));

function setAllOpen(open) {
  // The outermost rows stay open, because closing them leaves nothing to see.
  const others = rows.filter((row) => row.kind !== "mpi");
  others.forEach((row) => (row.open = open || row.depth === 0));
  updateVisible();
}

/** Returns how many rows there are if everything is open except for closed MPIs. */
function countRows() {
  let count = 0;
  for (let index = 0; index < rows.length; count++) {
    const isClosed = rows[index].kind === "mpi" && !rows[index].open;
    index = isClosed ? rows[index].next : index + 1;
  }
  return count;
}

function ancestorsOf(index) {
  const ancestors = [];
  for (let other = 0; other < index; ) {
    if (rows[other].next > index) {
      ancestors.push(other);
      other += 1;
    } else {
      other = rows[other].next;
    }
  }
  return ancestors;
}

function select(index) {
  selected = index;
  picked = null;
  const closed = ancestorsOf(index).filter((ancestor) => !rows[ancestor].open);
  if (closed.length > 0) {
    closed.forEach((ancestor) => (rows[ancestor].open = true));
    updateVisible();
  }
  tree.scrollTo(lineOf(index), 1);
  $("tree").setAttribute("aria-activedescendant", `row-${index}`);
  showBytes();
  showSection();
}

$("tree").addEventListener("click", (event) => {
  const row = event.target.closest(".row");
  if (!row) return;
  const index = Number(row.dataset.index);
  // A click on the row that is already selected folds it, like a click on its marker.
  const isToggle = index === selected || event.target.className === "marker";
  if (canOpen(index) && isToggle) {
    setOpen(index, !isOpen(index));
  } else if (hasChildren(index)) {
    setOpen(index, true);
  }
  select(index);
});

$("tree").addEventListener("pointermove", (event) => {
  const row = event.target.closest(".row");
  setHovered(row ? Number(row.dataset.index) : null);
});
$("tree").addEventListener("pointerleave", () => setHovered(null));

function setHovered(index) {
  if (hovered === index || $("details").hidden) return;
  hovered = index;
  bytes.render();
}

$("tree").addEventListener("keydown", (event) => {
  if (event.metaKey || event.ctrlKey || event.altKey) return;
  const line = lineOf(selected);
  const nextLine = line + 1 + (fullValues.get(selected)?.lines ?? 0);
  const page = Math.floor($("tree").clientHeight / tree.lineHeight) - 1;
  const move = (to) => select(visible[Math.max(0, Math.min(visible.length - 1, to))].index);
  const actions = {
    ArrowUp: () => move(line - 1),
    ArrowDown: () => move(nextLine),
    PageUp: () => move(line - page),
    PageDown: () => move(Math.max(nextLine, line + page)),
    Home: () => move(0),
    End: () => move(visible.length - 1),
    ArrowRight: () => {
      if (!canOpen(selected)) return;
      if (isOpen(selected)) move(nextLine);
      else setOpen(selected, true);
    },
    ArrowLeft: () => {
      const parent = ancestorsOf(selected).at(-1);
      if (canOpen(selected) && isOpen(selected)) setOpen(selected, false);
      else if (parent !== undefined) select(parent);
    },
    Enter: () => canOpen(selected) && setOpen(selected, !isOpen(selected)),
    " ": () => canOpen(selected) && setOpen(selected, !isOpen(selected)),
  };
  if (actions[event.key] && event.target === $("tree")) {
    event.preventDefault();
    actions[event.key]();
  }
});

// The JSON

function renderJsonLine(index) {
  const line = jsonLines[index];
  const shown = line.length > MAX_SHOWN_LENGTH ? `${line.slice(0, MAX_SHOWN_LENGTH)}…` : line;
  const node = element("div", "json-line", "");
  let end = 0;
  for (const { 0: string, index: start } of shown.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"/g)) {
    if (!shown.startsWith(": ", start + string.length)) continue;
    node.append(shown.slice(end, start), element("span", "name", string));
    end = start + string.length;
  }
  node.append(shown.slice(end));
  node.dataset.index = index;
  node.classList.toggle("selected", index === selectedLine && !$("specification").hidden);
  return [node, index];
}

function selectLine(index) {
  selectedLine = Math.max(0, Math.min(jsonLines.length - 1, index));
  json.scrollTo(selectedLine, 1);
  showSection();
}

$("json").addEventListener("click", (event) => {
  const line = event.target.closest(".json-line");
  // Dragging over text selects it.
  if (line && !$("specification").hidden && getSelection().isCollapsed) selectLine(Number(line.dataset.index));
});

$("json").addEventListener("keydown", (event) => {
  const step = { ArrowUp: -1, ArrowDown: 1 }[event.key];
  if (!step || $("specification").hidden || event.metaKey || event.ctrlKey || event.altKey) return;
  event.preventDefault();
  selectLine(selectedLine + step);
});

function isJsonShown() {
  return $("show-json").ariaPressed === "true";
}

/** Shows either the packets or the JSON. */
function updateFormat() {
  const isJson = isJsonShown();
  $("tree").hidden = isJson;
  $("json").hidden = !isJson;
  document.querySelectorAll(".for-packets").forEach((node) => (node.hidden = isJson));
  updateSide();
  if (isJson) {
    jsonLines ??= dump.json().trimEnd().split("\n");
    json.setCount(jsonLines.length);
    showSection();
  } else {
    select(selected);
  }
}

/** Shows what the checkboxes say next to the packets or the JSON. */
function updateSide() {
  $("details").hidden = isJsonShown() || !$("show-bytes").checked;
  $("specification").hidden = !$("show-specification").checked;
  $("side").hidden = $("divider").hidden = $("details").hidden && $("specification").hidden;
}

function setJsonShown(isShown) {
  $("show-json").ariaPressed = $("show-format").ariaPressed = isShown;
  $("show-packets").ariaPressed = $("show-rfc").ariaPressed = !isShown;
  updateFormat();
}

$("show-packets").addEventListener("click", () => setJsonShown(false));
$("show-json").addEventListener("click", () => setJsonShown(true));

// The bytes

function bytesPerLine() {
  return $("bytes").clientWidth >= 620 ? 16 : 8;
}

function hexOf(buffer, start, end) {
  const bytes = bufferOf({ buffer }).subarray(start, end);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function isPicked(offset) {
  return picked && offset >= Math.min(picked.from, picked.to) && offset <= Math.max(picked.from, picked.to);
}

function markOf(offset) {
  const row = rows[selected];
  const isInside = (range) => offset >= range.start && offset < range.end;
  const isWhole = row.end - row.start === bufferOf(row).length;
  const hover = hovered === null ? null : rows[hovered];
  if (hover && hover.buffer === row.buffer && hovered !== selected && isInside(hover)) {
    return "hovered";
  }
  return isInside(row) && !isWhole ? "marked" : "";
}

function renderBytes(line) {
  const row = rows[selected];
  const buffer = bufferOf(row);
  const perLine = bytesPerLine();
  const start = line * perLine;
  const end = Math.min(start + perLine, buffer.length);
  const packetsOfLine = (packets.get(row.buffer) ?? []).filter(
    (packet) => packet.start < end && packet.end > start,
  );
  const digits = element("span", "digits", "");
  const characters = element("span", "characters", "");
  let run;
  for (let offset = start; offset < end; offset++) {
    const byte = buffer[offset];
    const packet = packetsOfLine.findLast((packet) => offset >= packet.start && offset < packet.end);
    if (!run || run.packet !== packet) {
      run = { packet, element: renderRun(packet, start, end) };
      digits.append(run.element);
    }
    const mark = isPicked(offset) ? "picked" : markOf(offset);
    const isPrintable = byte >= 0x20 && byte < 0x7f;
    const digit = element("span", mark, byte.toString(16).padStart(2, "0"));
    const character = element("span", mark, isPrintable ? String.fromCharCode(byte) : "·");
    digit.dataset.offset = character.dataset.offset = offset;
    run.element.append(digit);
    characters.append(character);
  }
  const node = element("div", "line", "");
  node.append(element("span", "offset", start.toString(16).padStart(8, "0")), digits, characters);
  node.style.setProperty("--per-line", perLine);
  return [node, line];
}

/** Returns the element for the bytes of a packet that are on a line. */
function renderRun(packet, lineStart, lineEnd) {
  if (!packet) return element("span", "run", "");
  const run = element("span", `run packet ${groupOf(packet)}`, "");
  // Packets next to each other may have the same color, so a gap separates them.
  run.classList.toggle("starts", packet.start > lineStart);
  run.classList.toggle("ends", packet.end < lineEnd);
  return run;
}

function showBytes() {
  if (rows.length === 0 || $("details").hidden) return;
  const row = rows[selected];
  const len = row.end - row.start;
  describeBytes();
  bytes.setCount(Math.ceil(bufferOf(row).length / bytesPerLine()));
  if (len > 0) {
    bytes.scrollTo(Math.floor(row.start / bytesPerLine()), 2);
  }
}

/** Returns the bytes that copying is about: the ones selected with the pointer, or the row. */
function chosenBytes() {
  const { start, end } = rows[selected];
  if (!picked) return { start, end };
  return { start: Math.min(picked.from, picked.to), end: Math.max(picked.from, picked.to) + 1 };
}

function describeBytes() {
  const { start, end } = chosenBytes();
  const len = end - start;
  const range = `${len} ${len === 1 ? "byte" : "bytes"} at ${start}`;
  $("bytes-range").textContent = len === 0 ? "Computed, not part of the data" : (picked ? "Selected " : "") + range;
  $("copy-bytes").textContent = picked?.column === "characters" ? "Copy text" : "Copy bytes";
  $("copy-bytes").disabled = len === 0;
  $("bytes").dataset.column = picked?.column ?? "";
}

$("show-bytes").addEventListener("change", () => {
  updateSide();
  showBytes();
  // The specification has more or less space now.
  shownSection = "";
  showSection();
  tree.scrollTo(lineOf(selected), 1);
});

// A line may fit more or fewer bytes now, which moves the selected ones.
new ResizeObserver(showBytes).observe($("bytes"));

/** Returns the byte closest to the pointer, going by the column that the selection is in. */
function byteAt(event, column) {
  const cells = $("bytes").querySelector(`.${column}`).getBoundingClientRect();
  const width = $("bytes").querySelector(".digits").getBoundingClientRect().width / bytesPerLine();
  const top = $("bytes").getBoundingClientRect().top;
  const index = Math.floor((event.clientX - cells.left) / (column === "digits" ? width : width / 3));
  const line = Math.max(0, Math.floor((event.clientY - top + $("bytes").scrollTop) / bytes.lineHeight));
  const offset = line * bytesPerLine() + Math.max(0, Math.min(bytesPerLine() - 1, index));
  return Math.min(offset, bufferOf(rows[selected]).length - 1);
}

function pick(from, to, column) {
  picked = { from, to, column };
  describeBytes();
  bytes.scrollTo(Math.floor(to / bytesPerLine()));
}

$("bytes").addEventListener("pointerdown", (event) => {
  const column = event.target.closest(".digits, .characters")?.classList[0];
  if (event.button !== 0 || !column) return;
  const from = byteAt(event, column);
  const drag = new AbortController();
  $("bytes").setPointerCapture(event.pointerId);
  const onMove = (event) => {
    const to = byteAt(event, column);
    if (picked || to !== from) pick(from, to, column);
  };
  const onUp = () => {
    drag.abort();
    if (!picked) selectByte(from);
  };
  picked = null;
  $("bytes").addEventListener("pointermove", onMove, { signal: drag.signal });
  $("bytes").addEventListener("pointerup", onUp, { signal: drag.signal });
  $("bytes").addEventListener("pointercancel", () => drag.abort(), { signal: drag.signal });
});

/** Selects the innermost row that a byte belongs to. */
function selectByte(offset) {
  // Rows are in the order of the tree, so the last match is the innermost one.
  const { buffer } = rows[selected];
  const match = rows.findLastIndex(
    (row) => row.buffer === buffer && offset >= row.start && offset < row.end,
  );
  if (match >= 0) select(match);
}

$("bytes").addEventListener("keydown", (event) => {
  if (event.key !== "a" || !(event.metaKey || event.ctrlKey)) return;
  event.preventDefault();
  pick(0, bufferOf(rows[selected]).length - 1, picked?.column ?? "digits");
});

/** Returns the chosen bytes the way the column they were selected in shows them. */
function chosenText() {
  const { start, end } = chosenBytes();
  const { buffer } = rows[selected];
  if (picked?.column !== "characters") return hexOf(buffer, start, end);
  return new TextDecoder().decode(bufferOf({ buffer }).subarray(start, end));
}

document.addEventListener("copy", (event) => {
  if (!picked || document.activeElement !== $("bytes")) return;
  event.preventDefault();
  event.clipboardData.setData("text/plain", chosenText());
  report(copiedMessage());
});

function copiedMessage() {
  return picked?.column === "characters" ? "Copied text." : "Copied bytes.";
}

// The specifications

/** Returns the text of a specification, with an element for every section. */
async function loadDocument(file) {
  const response = await fetch(file);
  if (!response.ok) throw new Error(`${file} could not be loaded`);
  const text = await response.text();
  if (file.endsWith(".md")) {
    const node = element("div", "markdown", "");
    node.innerHTML = bindings.markdownToHtml(text);
    return node;
  }
  const node = element("div", "rfc", "");
  // Only headings start with a number at the start of a line.
  for (const section of text.split(/^(?=\d+(?:\.\d+)*\.  \S)/m)) {
    const part = element("pre", "", section);
    part.dataset.section = section.match(/^[\d.]*(?=\.  )/)?.[0] ?? "";
    node.append(part);
  }
  return node;
}

/** Returns the row of the tables below a heading that starts with a text. */
function findTableRow(heading, text) {
  for (let node = heading.nextElementSibling; node && !/^H\d$/.test(node.tagName); node = node.nextElementSibling) {
    const row = [...node.querySelectorAll("tbody > tr")].find((row) => row.cells[0].textContent === text);
    if (row) return row;
  }
}

/** Shows what the chosen specification says about the selected row or line. */
async function showSection() {
  if (rows.length === 0 || $("specification").hidden) return;
  const found = JSON.parse(isJsonShown() ? dump.sectionsOfLine(selectedLine) : dump.sectionsOfRow(selected));
  const [rfc, number] = found.rfc;
  const isRfc = $("show-rfc").ariaPressed === "true";
  const file = isRfc ? `rfc/rfc${rfc}.txt` : "SPEC.md";
  const section = isRfc ? `${file} ${number}` : `${file} ${found.json} ${found.json_row}`;
  $("show-rfc").textContent = `RFC ${rfc}`;
  // This is how GitHub turns headings into anchors.
  const anchor = found.json.toLowerCase().replace(/[^\w\s-]/g, "").replaceAll(" ", "-");
  $("open-section").href = isRfc
    ? `https://www.rfc-editor.org/rfc/rfc${rfc}#section-${number}`
    : `https://github.com/rpgp/cli/blob/main/pgp-json/SPEC.md#${anchor}`;
  if (section === shownSection) return;
  shownSection = section;
  if (!documents.has(file)) documents.set(file, loadDocument(file));
  let text;
  try {
    text = await documents.get(file);
  } catch {
    documents.delete(file);
    shownSection = "";
    return report("The specification could not be loaded.", true);
  }
  // Something else may have been selected in the meantime.
  if (section !== shownSection) return;
  if ($("document").firstChild !== text) $("document").replaceChildren(text);
  text.querySelector(".current")?.classList.remove("current");
  if (isRfc) {
    const part = text.querySelector(`[data-section="${number}"]`);
    part.classList.add("current");
    $("document").scrollTop = part.offsetTop;
  } else {
    const heading = [...text.children].find((node) => /^H\d$/.test(node.tagName) && node.textContent === found.json);
    const row = findTableRow(heading, found.json_row);
    row?.classList.add("current");
    $("document").scrollTop = heading.offsetTop;
    row?.scrollIntoView({ block: "nearest" });
  }
}

$("show-specification").addEventListener("change", () => {
  updateSide();
  if (isJsonShown()) json.scrollTo(selectedLine, 1);
  else tree.scrollTo(lineOf(selected), 1);
  showBytes();
  showSection();
});

function setRfcShown(isShown) {
  $("show-rfc").ariaPressed = isShown;
  $("show-format").ariaPressed = !isShown;
  showSection();
}

$("show-rfc").addEventListener("click", () => setRfcShown(true));
$("show-format").addEventListener("click", () => setRfcShown(false));

// The divider in front of the bytes and the specification

/** Returns whether the side is below the tree, and not next to it. */
function isStacked() {
  return $("divider").offsetWidth > $("divider").offsetHeight;
}

/** Returns the part of the space that the side takes, in percent. */
function sideShare() {
  const [part, whole] = [$("side"), $("dump")].map((node) => node.getBoundingClientRect());
  return 100 * (isStacked() ? part.height / whole.height : part.width / whole.width);
}

function setSideShare(percent) {
  $("dump").style.setProperty("--side-share", `${Math.max(15, Math.min(85, percent))}%`);
}

$("divider").addEventListener("pointerdown", (event) => {
  if (event.button !== 0) return;
  // Dragging would select text otherwise.
  event.preventDefault();
  $("divider").setPointerCapture(event.pointerId);
});

$("divider").addEventListener("pointermove", (event) => {
  if (!$("divider").hasPointerCapture(event.pointerId)) return;
  const { right, bottom, width, height } = $("dump").getBoundingClientRect();
  setSideShare(100 * (isStacked() ? (bottom - event.clientY) / height : (right - event.clientX) / width));
});

$("divider").addEventListener("keydown", (event) => {
  const steps = isStacked() ? { ArrowUp: 2, ArrowDown: -2 } : { ArrowLeft: 2, ArrowRight: -2 };
  if (!steps[event.key]) return;
  event.preventDefault();
  setSideShare(sideShare() + steps[event.key]);
});

new ResizeObserver(() => {
  if ($("divider").hidden) return;
  $("divider").ariaOrientation = isStacked() ? "horizontal" : "vertical";
  $("divider").ariaValueNow = Math.round(sideShare());
}).observe($("side"));

// Loading data

function load(data, { password = "", key = "", isExample = false } = {}) {
  input = data;
  $("password").value = password;
  $("session-key").value = key;
  if (dissect()) {
    $("start").hidden = true;
    $("dump").hidden = $("toolbar").hidden = $("clear").hidden = false;
    // The tree has a height only while it is shown.
    $("tree").hidden = false;
    const fragment = linkFragment();
    $("copy-link").disabled = fragment === "";
    $("copy-link").title = fragment === "" ? "This is too large for a link" : "The link contains the data itself";
    if (location.hash !== fragment) {
      // Browsers keep addresses in their history, and may sync it.
      setAddress(hasSecretKey() && !isExample ? "" : fragment);
    }
    if (countRows() * tree.lineHeight <= $("tree").clientHeight) setAllOpen(true);
    selected = Math.max(0, rows.findIndex((row) => row.kind === "packet"));
    $("json").scrollTop = 0;
    updateFormat();
    $(isJsonShown() ? "json" : "tree").focus();
  }
}

function enteredSecrets() {
  return { password: $("password").value, key: $("session-key").value };
}

/** Returns whether there is something to show. Reports errors in the element with the ID `place`. */
function dissect({ password, key } = enteredSecrets(), place = "status") {
  let next;
  try {
    next = new bindings.Dump(input, key, password);
  } catch (error) {
    const isCrash = error instanceof WebAssembly.RuntimeError;
    report(isCrash ? "This takes more memory than the browser allows." : `Session key: ${error.message}`, true, place);
    return false;
  }
  const nextRows = JSON.parse(next.rows());
  if (nextRows.length === 0) {
    next.free();
    report("There is nothing in this data.", true);
    return false;
  }
  dump?.free();
  dump = next;
  rows = nextRows;
  buffers = new Map();
  packets = Map.groupBy(rows.filter((row) => row.kind === "packet"), (row) => row.buffer);
  fullValues = new Map();
  jsonLines = null;
  selectedLine = 0;
  selected = 0;
  hovered = null;
  const canUse = (label) => rows.some((row) => row.label === label);
  const hasLock = canUse("Symmetric Key Encrypted Session Key") || canUse("Encrypted secret key");
  const hasEncryptedData = rows.some((row) => /Encrypted.* Data$/.test(row.label));
  $("password-label").hidden = !hasLock;
  $("session-key-label").hidden = !hasEncryptedData;
  $("secrets").hidden = !hasLock && !hasEncryptedData;
  $("show-mpis").disabled = mpis().length === 0;
  setMpisOpen(mpis(), $("show-mpis").checked);
  updateVisible();
  report("");
  reportDecryption({ password, key }, place === "decrypt-result");
  return true;
}

function reportDecryption({ password, key }, isRequested) {
  const count = (pattern) => rows.filter((row) => pattern.test(row.label)).length;
  const locked = count(LOCKED_LABEL);
  const opened = count(/^Decrypted$/);
  const fields = [
    { name: "password", value: password, isUsable: !$("password-label").hidden },
    { name: "session key", value: key, isUsable: !$("session-key-label").hidden },
  ].filter((field) => field.isUsable);
  const entered = fields.filter((field) => field.value !== "");
  const names = (list) => list.map((field) => field.name).join(" or ");
  $("decrypt").textContent = opened > 0 ? "Show encrypted" : "Decrypt";
  if (opened > 0) {
    report(opened < locked ? `Decrypted ${opened} of ${locked} parts` : "Decrypted", false, "decrypt-result");
  } else if (entered.length > 0) {
    report(`Could not decrypt with this ${names(entered)}`, true, "decrypt-result");
  } else {
    report(isRequested ? `Enter a ${names(fields)}` : "", true, "decrypt-result");
  }
}

function clear() {
  dump?.free();
  dump = null;
  rows = [];
  buffers = new Map();
  packets = new Map();
  fullValues = new Map();
  jsonLines = null;
  tree.setCount(0);
  json.setCount(0);
  bytes.setCount(0);
  $("dump").hidden = $("toolbar").hidden = $("clear").hidden = true;
  $("start").hidden = false;
  $("input").value = "";
  $("input").focus();
  setAddress("");
  report("");
}

function hasSecretKey() {
  return rows.some((row) => /^Secret (Key|Subkey)$/.test(row.label) || /PRIVATE KEY/.test(row.value));
}

function setAddress(fragment) {
  if (location.hash !== fragment) history.pushState(null, "", location.pathname + fragment);
}

function report(message, isError = false, place = "status") {
  $(place).textContent = message;
  $(place).classList.toggle("error", isError);
}

async function loadFile(file) {
  if (file) load(new Uint8Array(await file.arrayBuffer()));
}

$("input").addEventListener("input", () => {
  const text = $("input").value;
  // Typing by hand should not start with an error, so wait for a whole block.
  if (/-----END PGP [A-Z ]+-----/.test(text)) load(new TextEncoder().encode(text));
});

$("input").addEventListener("paste", (event) => {
  const text = event.clipboardData.getData("text");
  if ($("input").value === "" && text.trim() !== "") {
    event.preventDefault();
    load(new TextEncoder().encode(text));
  }
});

document.addEventListener("paste", (event) => {
  if (event.target.matches("input, textarea")) return;
  const text = event.clipboardData.getData("text");
  if (text.trim() !== "") load(new TextEncoder().encode(text));
});

$("file").addEventListener("change", (event) => {
  loadFile(event.target.files[0]);
  event.target.value = "";
});

document.addEventListener("dragover", (event) => event.preventDefault());
document.addEventListener("drop", (event) => {
  event.preventDefault();
  loadFile(event.dataTransfer.files[0]);
});

$("examples").addEventListener("click", async (event) => {
  const { file, ...secrets } = event.target.dataset;
  if (!file) return;
  const response = await fetch(`examples/${file}`);
  if (!response.ok) return report("The example could not be loaded.", true);
  load(new Uint8Array(await response.arrayBuffer()), { ...secrets, isExample: true });
});

function decrypt() {
  if (!dissect(enteredSecrets(), "decrypt-result")) return;
  const results = ["Decrypted", "Password", "Decryption"];
  const found = results.map((label) => rows.findIndex((row) => row.label === label));
  selected = found.find((index) => index >= 0) ?? 0;
  updateFormat();
}

function showEncrypted() {
  // The secrets stay in their fields, so that decrypting again takes a single click.
  dissect({ password: "", key: "" });
  selected = rows.findIndex((row) => LOCKED_LABEL.test(row.label));
  updateFormat();
}

$("decrypt").addEventListener("click", () => {
  if ($("decrypt").textContent === "Decrypt") decrypt();
  else showEncrypted();
});
$("secrets").addEventListener("input", () => {
  $("decrypt").textContent = "Decrypt";
  report("", false, "decrypt-result");
});
$("secrets").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && event.target.matches("input")) decrypt();
});

$("clear").addEventListener("click", clear);
$("home").addEventListener("click", (event) => {
  // These open the link in a new tab or window.
  if (event.metaKey || event.ctrlKey || event.shiftKey) return;
  event.preventDefault();
  clear();
});

$("expand").addEventListener("click", () => {
  const open = $("expand").textContent === "Expand all";
  // The selected row may be about to disappear, so its packet takes over.
  if (!open) selected = ancestorsOf(selected)[1] ?? selected;
  setAllOpen(open);
  select(selected);
});

// Light and dark

const systemIsDark = matchMedia("(prefers-color-scheme: dark)");

function isDark() {
  const chosen = document.documentElement.style.colorScheme;
  return chosen === "" ? systemIsDark.matches : chosen === "dark";
}

function labelColorScheme() {
  const label = isDark() ? "Switch to light mode" : "Switch to dark mode";
  $("color-scheme").title = $("color-scheme").ariaLabel = label;
}

$("color-scheme").addEventListener("click", () => {
  const scheme = isDark() ? "light" : "dark";
  document.documentElement.style.colorScheme = scheme;
  labelColorScheme();
  localStorage.setItem("color-scheme", scheme);
});
systemIsDark.addEventListener("change", labelColorScheme);
labelColorScheme();

// Sharing

async function copy(text, message) {
  try {
    await navigator.clipboard.writeText(text);
    report(message);
    setTimeout(() => $("status").textContent === message && report(""), 4000);
  } catch {
    report("The browser did not allow copying.", true);
  }
}

$("copy-text").addEventListener("click", () => copy(dump.text($("show-mpis").checked), "Copied as text."));

$("copy-json").addEventListener("click", () => copy(dump.json(), "Copied as JSON."));

$("copy-bytes").addEventListener("click", () => copy(chosenText(), copiedMessage()));

/** Returns the end of a link that contains the data, or nothing if there is too much of it. */
function linkFragment() {
  if (input.length > MAX_LINK_BYTES) return "";
  const base64 = btoa(Array.from(input, (byte) => String.fromCharCode(byte)).join(""));
  return `#${base64.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")}`;
}

$("copy-link").addEventListener("click", () => {
  const hasSecret = $("session-key").value !== "" || $("password").value !== "";
  // Browsers do not send the part after # to the server.
  copy(
    location.origin + location.pathname + linkFragment(),
    hasSecret ? "Copied a link with the data, but without the secret." : "Copied a link with the data.",
  );
});

function loadFromLink() {
  const data = location.hash.slice(1).replaceAll("-", "+").replaceAll("_", "/");
  if (data === "") return clear();
  try {
    load(Uint8Array.from(atob(data), (character) => character.charCodeAt(0)));
  } catch {
    report("The link is damaged.", true);
  }
}

function start() {
  bindings = window.wasmBindings;
  $("pgp-dump-version").textContent = bindings.pgpDumpVersion();
  $("rpgp-version").textContent = bindings.rpgpVersion();
  if (location.hash !== "") loadFromLink();
  window.addEventListener("hashchange", loadFromLink);
}

if (window.wasmBindings) start();
else window.addEventListener("TrunkApplicationStarted", start, { once: true });
