const findCommentStart = (line) => {
  let quote = "";
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    const next = line[index + 1];
    if (quote) {
      if (char === quote && line[index - 1] !== "\\") quote = "";
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === "#") return index;
    if (char === "/" && next === "/") return index;
  }
  return -1;
};

const commentText = (line) => {
  const index = findCommentStart(line);
  if (index < 0) return "";
  return line.slice(index).replace(/^(#|\/\/)\s*/u, "");
};

const stripLineComment = (line) => {
  const index = findCommentStart(line);
  return index < 0 ? line : line.slice(0, index);
};

const maskQuotedStrings = (line) => line.replace(/"([^"\\]|\\.)*"/gu, '""').replace(/'([^'\\]|\\.)*'/gu, "''");

const braceDelta = (line) => {
  const code = maskQuotedStrings(stripLineComment(line));
  let delta = 0;
  for (const char of code) {
    if (char === "{") delta += 1;
    if (char === "}") delta -= 1;
  }
  return delta;
};

const computeHeredocLines = (lines) => {
  const heredocLines = new Set();
  let marker = "";
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (marker) {
      heredocLines.add(index + 1);
      if (line.trim() === marker) marker = "";
      continue;
    }
    const match = line.match(/<<-?\s*["']?([A-Za-z_][A-Za-z0-9_-]*)["']?/u);
    if (match) {
      marker = match[1];
    }
  }
  return { heredocLines, unterminatedMarker: marker };
};

const blockAddress = (type, first, second) => {
  if (type === "resource") return `${first}.${second}`;
  if (type === "data") return `data.${first}.${second}`;
  if (type === "module") return `module.${first}`;
  if (type === "variable") return `var.${first}`;
  if (type === "output") return `output.${first}`;
  return first || "unknown";
};

const parseHclBlocks = (source) => {
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const heredoc = computeHeredocLines(lines);
  const heredocLines = heredoc.heredocLines;
  const blocks = [];
  const stack = [];
  const diagnostics = [];
  let totalDepth = 0;

  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    const line = lines[index];
    if (!heredocLines.has(lineNumber)) {
      const code = stripLineComment(line);
      const blockMatch =
        code.match(/^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{/u) ||
        code.match(/^\s*(module|variable|output)\s+"([^"]+)"\s*\{/u);
      if (blockMatch) {
        const type = blockMatch[1];
        const first = blockMatch[2];
        const second = blockMatch[3];
        const block = {
          type,
          address: blockAddress(type, first, second),
          startLine: lineNumber,
          endLine: lineNumber,
          startDepth: stack.length
        };
        stack.push({ block, depth: 0 });
        blocks.push(block);
      }
    }

    const delta = heredocLines.has(lineNumber) ? 0 : braceDelta(line);
    totalDepth += delta;
    if (totalDepth < 0) {
      diagnostics.push({
        type: "parse_failed",
        line: lineNumber,
        message: "unexpected closing brace"
      });
      totalDepth = 0;
    }
    for (const frame of stack) {
      frame.depth += delta;
      frame.block.endLine = lineNumber;
    }
    while (stack.length > 0 && stack[stack.length - 1].depth <= 0) {
      stack.pop();
    }
  }

  if (stack.length > 0 || totalDepth > 0) {
    diagnostics.push({
      type: "parse_failed",
      line: lines.length,
      message: "unclosed Terraform block or brace"
    });
  }
  if (heredoc.unterminatedMarker) {
    diagnostics.push({
      type: "parse_failed",
      line: lines.length,
      message: `unterminated heredoc ${heredoc.unterminatedMarker}`
    });
  }

  return { blocks, heredocLines, diagnostics };
};

const findBlockForLine = (blocks, lineNumber) => {
  return blocks
    .filter((block) => block.startLine <= lineNumber && lineNumber <= block.endLine)
    .sort((left, right) => right.startLine - left.startLine)[0];
};

const findNextBlock = (blocks, lineNumber, maxDistance) => {
  return blocks.find((block) => block.startLine > lineNumber && block.startLine - lineNumber <= maxDistance);
};

const scopeForLine = (blocks, lineNumber, options = {}) => {
  const maxDistance = options.nearbyLines ?? 2;
  const current = findBlockForLine(blocks, lineNumber);
  const block = current || findNextBlock(blocks, lineNumber, maxDistance);
  if (!block) return { scope: "line" };
  if (block.type === "module") {
    return {
      scope: "module",
      terraformAddress: block.address,
      terraformBlockType: block.type,
      moduleAddress: block.address
    };
  }
  return {
    scope: "block",
    terraformAddress: block.address,
    terraformBlockType: block.type
  };
};

module.exports = {
  commentText,
  computeHeredocLines,
  findCommentStart,
  parseHclBlocks,
  scopeForLine,
  stripLineComment
};
