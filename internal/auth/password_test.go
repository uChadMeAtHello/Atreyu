package auth

import (
	"strings"
	"testing"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected error for <12 char password")
	}

	hash, err := HashPassword("CorrectHorseBatteryStaple!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected PHC format: %s", hash)
	}

	ok, err := VerifyPassword("CorrectHorseBatteryStaple!2026", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, ok=%v err=%v", ok, err)
	}

	bad, err := VerifyPassword("WrongHorseBatteryStaple!2026", hash)
	if err != nil || bad {
		t.Fatalf("expected wrong password rejection, bad=%v err=%v", bad, err)
	}
}
