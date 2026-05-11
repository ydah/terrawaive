package terrawaive

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var excludedDirs = map[string]bool{
	".git":              true,
	".terraform":        true,
	".terragrunt-cache": true,
	"node_modules":      true,
	"vendor":            true,
}

func isCandidatePath(relative string) bool {
	base := filepath.Base(relative)
	return strings.HasSuffix(relative, ".tf") ||
		strings.HasSuffix(relative, ".tf.json") ||
		base == ".trivyignore" ||
		base == ".trivyignore.yaml" ||
		base == ".trivyignore.yml" ||
		base == ".tflint.hcl" ||
		base == ".checkov.yaml" ||
		base == "checkov.yaml"
}

func globToRegexp(pattern string) *regexp.Regexp {
	normalized := strings.TrimPrefix(normalizePath(pattern), "./")
	var builder strings.Builder
	builder.WriteString("^")
	for index := 0; index < len(normalized); index++ {
		char := normalized[index]
		if char == '*' && index+1 < len(normalized) && normalized[index+1] == '*' {
			if index+2 < len(normalized) && normalized[index+2] == '/' {
				builder.WriteString("(?:.*/)?")
				index += 2
			} else {
				builder.WriteString(".*")
				index++
			}
			continue
		}
		if char == '*' {
			builder.WriteString("[^/]*")
			continue
		}
		if char == '?' {
			builder.WriteString("[^/]")
			continue
		}
		builder.WriteString(regexp.QuoteMeta(string(char)))
	}
	builder.WriteString("$")
	return regexp.MustCompile(builder.String())
}

func matchesAny(relative string, patterns []string) bool {
	for _, pattern := range patterns {
		if globToRegexp(pattern).MatchString(relative) {
			return true
		}
	}
	return false
}

func hasGeneratedMarker(path string, markers []string) bool {
	if len(markers) == 0 {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	buffer := make([]byte, 4096)
	n, _ := file.Read(buffer)
	prefix := string(buffer[:n])
	for _, marker := range markers {
		if marker != "" && strings.Contains(prefix, marker) {
			return true
		}
	}
	return false
}

func DiscoverRepository(repoRoot string, config Config) ([]FileRef, []Diagnostic, error) {
	files := []FileRef{}
	diagnostics := []Diagnostic{}
	err := filepath.WalkDir(repoRoot, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, relErr := filepath.Rel(repoRoot, path)
		if relErr != nil {
			return relErr
		}
		relative = normalizePath(relative)
		if entry.IsDir() {
			if relative != "." && (excludedDirs[entry.Name()] || matchesAny(relative+"/", config.Scan.Exclude) || matchesAny(relative, config.Scan.Exclude)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if !isCandidatePath(relative) && !matchesAny(relative, config.Scan.Include) {
			return nil
		}
		if matchesAny(relative, config.Scan.Exclude) {
			return nil
		}
		if hasGeneratedMarker(path, config.Scan.GeneratedFileMarkers) {
			diagnostics = append(diagnostics, Diagnostic{
				Type:     "generated_file",
				FilePath: relative,
				Message:  "generated file marker found; action=" + config.Scan.GeneratedFileAction,
			})
			if config.Scan.GeneratedFileAction != "warning" {
				return nil
			}
		}
		files = append(files, FileRef{AbsolutePath: path, RelativePath: relative})
		return nil
	})
	sort.Slice(files, func(left, right int) bool {
		return files[left].RelativePath < files[right].RelativePath
	})
	return files, diagnostics, err
}
