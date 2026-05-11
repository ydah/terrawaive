package terrawaive

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

type HCLBlock struct {
	Type      string
	Address   string
	StartLine int
	EndLine   int
}

type ScopeInfo struct {
	Scope              string
	TerraformAddress   string
	TerraformBlockType string
	ModuleAddress      string
}

func findCommentStart(line string) int {
	quote := rune(0)
	for index, char := range line {
		if quote != 0 {
			if char == quote && (index == 0 || line[index-1] != '\\') {
				quote = 0
			}
			continue
		}
		if char == '"' || char == '\'' {
			quote = char
			continue
		}
		if char == '#' {
			return index
		}
		if char == '/' && index+1 < len(line) && line[index+1] == '/' {
			return index
		}
	}
	return -1
}

func commentText(line string) string {
	index := findCommentStart(line)
	if index < 0 {
		return ""
	}
	return strings.TrimSpace(regexp.MustCompile(`^(#|//)\s*`).ReplaceAllString(line[index:], ""))
}

func stripLineComment(line string) string {
	index := findCommentStart(line)
	if index < 0 {
		return line
	}
	return line[:index]
}

func computeHeredocLines(lines []string) (map[int]bool, string) {
	heredocLines := map[int]bool{}
	marker := ""
	pattern := regexp.MustCompile(`<<-?\s*["']?([A-Za-z_][A-Za-z0-9_-]*)["']?`)
	for index, line := range lines {
		lineNumber := index + 1
		if marker != "" {
			heredocLines[lineNumber] = true
			if strings.TrimSpace(line) == marker {
				marker = ""
			}
			continue
		}
		matches := pattern.FindStringSubmatch(line)
		if len(matches) > 1 {
			marker = matches[1]
		}
	}
	return heredocLines, marker
}

func blockAddress(blockType string, labels []string) string {
	if blockType == "resource" && len(labels) >= 2 {
		return labels[0] + "." + labels[1]
	}
	if blockType == "data" && len(labels) >= 2 {
		return "data." + labels[0] + "." + labels[1]
	}
	if blockType == "module" && len(labels) >= 1 {
		return "module." + labels[0]
	}
	if blockType == "variable" && len(labels) >= 1 {
		return "var." + labels[0]
	}
	if blockType == "output" && len(labels) >= 1 {
		return "output." + labels[0]
	}
	return "unknown"
}

func hclBodyBlocks(file *hcl.File) []HCLBlock {
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	schema := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
		{Type: "resource", LabelNames: []string{"type", "name"}},
		{Type: "data", LabelNames: []string{"type", "name"}},
		{Type: "module", LabelNames: []string{"name"}},
		{Type: "variable", LabelNames: []string{"name"}},
		{Type: "output", LabelNames: []string{"name"}},
	}}
	content, _, _ := body.PartialContent(schema)
	blocks := []HCLBlock{}
	for _, block := range content.Blocks {
		endLine := block.Body.MissingItemRange().End.Line
		if syntaxBody, ok := block.Body.(*hclsyntax.Body); ok {
			endLine = syntaxBody.SrcRange.End.Line
		}
		blocks = append(blocks, HCLBlock{
			Type:      block.Type,
			Address:   blockAddress(block.Type, block.Labels),
			StartLine: block.DefRange.Start.Line,
			EndLine:   endLine,
		})
	}
	return blocks
}

func fallbackBlocks(source string) []HCLBlock {
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{`),
		regexp.MustCompile(`^\s*(module|variable|output)\s+"([^"]+)"\s*\{`),
	}
	blocks := []HCLBlock{}
	for index, line := range lines {
		code := stripLineComment(line)
		for _, pattern := range patterns {
			matches := pattern.FindStringSubmatch(code)
			if len(matches) == 0 {
				continue
			}
			labels := []string{}
			if len(matches) > 2 {
				labels = append(labels, matches[2])
			}
			if len(matches) > 3 {
				labels = append(labels, matches[3])
			}
			blocks = append(blocks, HCLBlock{
				Type:      matches[1],
				Address:   blockAddress(matches[1], labels),
				StartLine: index + 1,
				EndLine:   len(lines),
			})
		}
	}
	return blocks
}

func ParseHCLMap(source string, filePath string) ([]HCLBlock, map[int]bool, []Diagnostic) {
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	heredocLines, marker := computeHeredocLines(lines)
	diagnostics := []Diagnostic{}
	parser := hclparse.NewParser()
	file, hclDiags := parser.ParseHCL([]byte(source), filePath)
	if hclDiags.HasErrors() {
		for _, diag := range hclDiags {
			diagnostics = append(diagnostics, Diagnostic{
				Type:     "parse_failed",
				FilePath: filePath,
				Line:     diag.Subject.Start.Line,
				Message:  diag.Summary,
			})
		}
	}
	if marker != "" {
		diagnostics = append(diagnostics, Diagnostic{
			Type:     "parse_failed",
			FilePath: filePath,
			Line:     len(lines),
			Message:  fmt.Sprintf("unterminated heredoc %s", marker),
		})
	}
	if file != nil && !hclDiags.HasErrors() {
		return hclBodyBlocks(file), heredocLines, diagnostics
	}
	return fallbackBlocks(source), heredocLines, diagnostics
}

func findBlockForLine(blocks []HCLBlock, line int) *HCLBlock {
	var best *HCLBlock
	for index := range blocks {
		block := &blocks[index]
		if block.StartLine <= line && line <= block.EndLine {
			if best == nil || block.StartLine > best.StartLine {
				best = block
			}
		}
	}
	return best
}

func findNextBlock(blocks []HCLBlock, line int, maxDistance int) *HCLBlock {
	for index := range blocks {
		block := &blocks[index]
		if block.StartLine > line && block.StartLine-line <= maxDistance {
			return block
		}
	}
	return nil
}

func ScopeForLine(blocks []HCLBlock, line int, nearbyLines int) ScopeInfo {
	block := findBlockForLine(blocks, line)
	if block == nil {
		block = findNextBlock(blocks, line, nearbyLines)
	}
	if block == nil {
		return ScopeInfo{Scope: "line"}
	}
	if block.Type == "module" {
		return ScopeInfo{Scope: "module", TerraformAddress: block.Address, TerraformBlockType: block.Type, ModuleAddress: block.Address}
	}
	return ScopeInfo{Scope: "block", TerraformAddress: block.Address, TerraformBlockType: block.Type}
}
