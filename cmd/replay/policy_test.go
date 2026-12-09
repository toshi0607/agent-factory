package main

import (
	"path/filepath"
	"testing"
)

func TestCompareOnlyPolicyTraining(t *testing.T) {
	path := filepath.Join(t.TempDir(), "compare.yaml")
	writeFile(t, path, "compare:\n  opaque:\n    - message: google.cloud.secretmanager.v1.Secret\n      field: etag\n      kind: value\n")
	rules, err := loadComparePolicy(path, "training")
	if err != nil || rules == nil || len(rules.Opaque) != 1 || rules.Opaque[0].Field != "etag" {
		t.Fatalf("unexpected training policy: %+v (%v)", rules, err)
	}
	if _, err := loadComparePolicy(path, "holdout"); err == nil {
		t.Fatal("holdout accepted a reduced policy")
	}
	for _, invalid := range []string{
		"compare: {opaque: [], typo: true}\n",
		"compare: {opaque: [{message: google.cloud.secretmanager.v1.Secret, field: etag, kind: time}]}\n",
		"compare: {opaque: []}\n---\ncompare: {opaque: []}\n",
	} {
		writeFile(t, path, invalid)
		if _, err := loadComparePolicy(path, "training"); err == nil {
			t.Fatalf("training accepted invalid policy %q", invalid)
		}
	}
}
