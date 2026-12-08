package dilithium

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var reAVXReg = regexp.MustCompile(`\b[YZ](?:1[0-5]|[0-9])\b`)

// TestAMD64AVX2VZeroUpper verifies that every RET in amd64.s for an AVX2
// routine is preceded in its basic block by VZEROUPPER (with no subsequent
// YMM/ZMM instruction before RET).
func TestAMD64AVX2VZeroUpper(t *testing.T) {
	data, err := os.ReadFile("amd64.s")
	if err != nil {
		t.Fatalf("read amd64.s: %v", err)
	}

	var curFunc string
	funcUsesAVX := false
	clearedInBlock := false
	checkedRets := 0

	for lineNum, raw := range strings.Split(string(data), "\n") {
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "TEXT ") || strings.HasPrefix(line, "TEXT\t") {
			curFunc = strings.Fields(line)[1]
			funcUsesAVX = false
			clearedInBlock = false
			continue
		}
		if curFunc == "" {
			continue
		}
		if strings.HasSuffix(line, ":") {
			clearedInBlock = false
			continue
		}
		switch line {
		case "VZEROUPPER", "VZEROALL":
			clearedInBlock = true
		case "RET":
			if funcUsesAVX && !clearedInBlock {
				t.Errorf("amd64.s:%d: %s returns without VZEROUPPER", lineNum+1, curFunc)
			}
			clearedInBlock = false
			checkedRets++
		default:
			if reAVXReg.MatchString(line) {
				funcUsesAVX = true
				clearedInBlock = false
			}
		}
	}

	if checkedRets < 11 {
		t.Fatalf("expected at least 11 RET instructions in amd64.s, checked %d", checkedRets)
	}
}
