package keccakf1600

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var reAVXReg = regexp.MustCompile(`\b[YZ](?:1[0-5]|[0-9])\b`)

// TestAMD64AVX2VZeroUpper verifies that every RET in f1600x4_amd64.s for an AVX2
// routine is preceded in its basic block by VZEROUPPER (with no subsequent
// YMM/ZMM instruction before RET).
func TestAMD64AVX2VZeroUpper(t *testing.T) {
	data, err := os.ReadFile("f1600x4_amd64.s")
	if err != nil {
		t.Fatalf("read f1600x4_amd64.s: %v", err)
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
				t.Errorf("f1600x4_amd64.s:%d: %s returns without VZEROUPPER", lineNum+1, curFunc)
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

	if checkedRets < 1 {
		t.Fatalf("expected at least 1 RET instructions in f1600x4_amd64.s, checked %d", checkedRets)
	}
}
