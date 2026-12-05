package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestWebhookVerification_Valid(t *testing.T) {
	secret := "test-secret-1234"
	setSecret(secret)

	now := time.Now().Unix()
	timestampStr := strconv.FormatInt(now, 10)
	rawBody := `{"id":"evt_test_1","event":"transaction.status_changed","data":{"status":"completed"}}`

	sigPayload := timestampStr + "." + rawBody
	expectedSig := computeHMACSHA256(sigPayload, secret)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(rawBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", expectedSig)

	w := httptest.NewRecorder()
	handleWebhook(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Code)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["signature_valid"] != true {
		t.Errorf("expected signature_valid to be true, got %v", resp["signature_valid"])
	}
	if resp["status_detail"] != "verified" {
		t.Errorf("expected status_detail to be verified, got %v", resp["status_detail"])
	}
}

func TestWebhookVerification_InvalidSignature(t *testing.T) {
	secret := "test-secret-1234"
	setSecret(secret)

	now := time.Now().Unix()
	timestampStr := strconv.FormatInt(now, 10)
	rawBody := `{"id":"evt_test_2","event":"transaction.created"}`

	// Intentionally wrong signature
	badSig := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(rawBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", badSig)

	w := httptest.NewRecorder()
	handleWebhook(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK acknowledgment, got %d", w.Code)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["signature_valid"] != false {
		t.Errorf("expected signature_valid to be false, got %v", resp["signature_valid"])
	}
	if resp["status_detail"] != "invalid_signature" {
		t.Errorf("expected status_detail to be invalid_signature, got %v", resp["status_detail"])
	}
}

func TestWebhookVerification_ExpiredTimestamp(t *testing.T) {
	secret := "test-secret-1234"
	setSecret(secret)

	// 10 minutes in the past (> 300s)
	oldTime := time.Now().Unix() - 600
	timestampStr := strconv.FormatInt(oldTime, 10)
	rawBody := `{"id":"evt_test_3","event":"transaction.status_changed"}`

	sigPayload := timestampStr + "." + rawBody
	sig := computeHMACSHA256(sigPayload, secret)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(rawBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", sig)

	w := httptest.NewRecorder()
	handleWebhook(w, req)

	var resp map[string]interface{}
	_ = json.NewDecoder(w.Body).Decode(&resp)

	if resp["status_detail"] != "expired_timestamp" {
		t.Errorf("expected status_detail expired_timestamp, got %v", resp["status_detail"])
	}
}

func TestWebhookVerification_LegacySignatureFallback(t *testing.T) {
	oldSecret := "old-secret-1234"
	newSecret := "new-secret-5678"
	setSecret(oldSecret)

	nowStr := strconv.FormatInt(time.Now().Unix(), 10)
	rawBody := `{"id":"evt_legacy_1","event":"transaction.status_changed"}`

	sigPayload := nowStr + "." + rawBody
	primarySig := computeHMACSHA256(sigPayload, newSecret)
	legacySig := computeHMACSHA256(sigPayload, oldSecret)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(rawBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", nowStr)
	req.Header.Set("X-Inavate-Signature", primarySig)
	req.Header.Set("X-Inavate-Signature-Legacy", legacySig)

	w := httptest.NewRecorder()
	handleWebhook(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK acknowledgment, got %d", w.Code)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["signature_valid"] != true {
		t.Errorf("expected signature_valid to be true, got %v", resp["signature_valid"])
	}
	if resp["legacy_valid"] != true {
		t.Errorf("expected legacy_valid to be true, got %v", resp["legacy_valid"])
	}
	if resp["status_detail"] != "verified_legacy" {
		t.Errorf("expected status_detail verified_legacy, got %v", resp["status_detail"])
	}
}

// ---------------------------------------------------------------------------
// Security Attack Defense Test Suite
// Demonstrates how a webhook receiver avoids attacks and drops invalid requests
// ---------------------------------------------------------------------------

// Attack 1: Signature Forgery / Spoofing Attack
// Ensures that forged or invalid signatures are REJECTED (HTTP 401) and business logic is NEVER executed.
func TestAttack_ForgedSignature_RejectedAndIgnored(t *testing.T) {
	secret := "production-secret-9999"
	businessLogicExecuted := false

	// Secure production handler with simulated order fulfillment
	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		businessLogicExecuted = true
		return nil
	})

	now := time.Now().Unix()
	timestampStr := strconv.FormatInt(now, 10)
	rawBody := `{"id":"evt_forged_1","event":"transaction.status_changed","data":{"status":"settled"}}`

	// Forged signature generated by attacker without knowledge of the secret
	fakeSignature := "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef"

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(rawBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", fakeSignature)

	w := httptest.NewRecorder()
	handler(w, req)

	// 1. Must return 401 Unauthorized (NOT 200 OK)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for forged signature, got %d", w.Code)
	}

	// 2. Business logic must be IGNORED / NOT executed
	if businessLogicExecuted {
		t.Fatal("SECURITY BREACH: Business logic was executed on forged webhook!")
	}
}

// Attack 2: Payload Tampering / Man-In-The-Middle Bit-Flip Attack
// Ensures that if an attacker intercepts a legitimate webhook and changes a single byte
// (e.g. changing the transaction amount), the signature verification fails and it is rejected.
func TestAttack_PayloadTampering_BitFlip(t *testing.T) {
	secret := "production-secret-9999"
	businessLogicExecuted := false

	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		businessLogicExecuted = true
		return nil
	})

	now := time.Now().Unix()
	timestampStr := strconv.FormatInt(now, 10)

	// Legitimate payload generated by Inavate
	originalBody := `{"id":"evt_legit_10","amount":10.00,"event":"transaction.created"}`
	legitimateSignature := computeHMACSHA256(timestampStr+"."+originalBody, secret)

	// Attacker tampers with the amount in transit (10.00 -> 9999.00)
	tamperedBody := `{"id":"evt_legit_10","amount":9999.00,"event":"transaction.created"}`

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(tamperedBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", legitimateSignature) // original signature does NOT match tampered body!

	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for tampered payload, got %d", w.Code)
	}
	if businessLogicExecuted {
		t.Fatal("SECURITY BREACH: Tampered payload executed business logic!")
	}
}

// Attack 3: Replay Attack (Past Timestamp Interception)
// Ensures an attacker who captured a legitimate webhook cannot re-transmit it after the 300s window.
func TestAttack_ReplayAttack_Past(t *testing.T) {
	secret := "production-secret-9999"
	businessLogicExecuted := false

	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		businessLogicExecuted = true
		return nil
	})

	// Legitimate event intercepted 15 minutes ago (900s > 300s tolerance)
	oldTimestamp := time.Now().Unix() - 900
	timestampStr := strconv.FormatInt(oldTimestamp, 10)
	body := `{"id":"evt_old_1","event":"transaction.status_changed"}`
	validOldSignature := computeHMACSHA256(timestampStr+"."+body, secret)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", validOldSignature)

	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for replayed old webhook, got %d", w.Code)
	}
	if businessLogicExecuted {
		t.Fatal("SECURITY BREACH: Replayed webhook executed business logic!")
	}
}

// Attack 4: Future-Dated Timestamp Attack
// Ensures an attacker cannot forge future timestamps to bypass expiration windows.
func TestAttack_ReplayAttack_Future(t *testing.T) {
	secret := "production-secret-9999"
	businessLogicExecuted := false

	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		businessLogicExecuted = true
		return nil
	})

	// Timestamp 15 minutes in the future
	futureTimestamp := time.Now().Unix() + 900
	timestampStr := strconv.FormatInt(futureTimestamp, 10)
	body := `{"id":"evt_future_1","event":"transaction.status_changed"}`
	sig := computeHMACSHA256(timestampStr+"."+body, secret)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", timestampStr)
	req.Header.Set("X-Inavate-Signature", sig)

	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for future-dated webhook, got %d", w.Code)
	}
	if businessLogicExecuted {
		t.Fatal("SECURITY BREACH: Future-dated webhook executed business logic!")
	}
}

// Attack 5: Missing Headers Probe Attack
// Ensures arbitrary scanners and non-Inavate probes are rejected immediately.
func TestAttack_MissingHeaders(t *testing.T) {
	secret := "production-secret-9999"
	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		return nil
	})

	body := `{"test":"probe"}`
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(body)))
	// No X-Inavate-Timestamp or X-Inavate-Signature headers attached!

	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for probe with missing headers, got %d", w.Code)
	}
}

// Attack 6: Oversized Payload / Denial-of-Service (OOM Attack)
// Ensures that malicious actors flooding the endpoint with huge payloads are rejected at 1MB
// without exhausting system RAM.
func TestAttack_OversizedPayload_DoS(t *testing.T) {
	secret := "production-secret-9999"
	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		return nil
	})

	// 2 MB of garbage payload (> 1 MB limit)
	hugePayload := bytes.Repeat([]byte("A"), 2*1024*1024)

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(hugePayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Inavate-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("X-Inavate-Signature", "some_sig")

	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 StatusRequestEntityTooLarge for oversized payload, got %d", w.Code)
	}
}

// Attack 7: Idempotency Protection Test
// Ensures duplicate deliveries (e.g. from network retries) are processed safely without duplicate side effects.
func TestSecurity_IdempotencyDeduplication(t *testing.T) {
	secret := "production-secret-9999"

	// Mock database of processed event IDs
	processedEvents := make(map[string]bool)
	processingCount := 0

	handler := SecureProductionHandler(secret, func(event map[string]interface{}) error {
		eventID, _ := event["id"].(string)

		// Idempotency check: ignore if already processed
		if processedEvents[eventID] {
			// Already fulfilled, safely ignore duplicate delivery!
			return nil
		}

		processedEvents[eventID] = true
		processingCount++
		return nil
	})

	now := time.Now().Unix()
	timestampStr := strconv.FormatInt(now, 10)
	body := `{"id":"evt_idempotent_123","event":"transaction.status_changed"}`
	sig := computeHMACSHA256(timestampStr+"."+body, secret)

	// Delivery 1 (First attempt)
	req1 := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(body)))
	req1.Header.Set("X-Inavate-Timestamp", timestampStr)
	req1.Header.Set("X-Inavate-Signature", sig)
	w1 := httptest.NewRecorder()
	handler(w1, req1)

	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on first delivery, got %d", w1.Code)
	}

	// Delivery 2 (Duplicate retry from platform)
	req2 := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(body)))
	req2.Header.Set("X-Inavate-Timestamp", timestampStr)
	req2.Header.Set("X-Inavate-Signature", sig)
	w2 := httptest.NewRecorder()
	handler(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on duplicate delivery, got %d", w2.Code)
	}

	// Verify that side effects were executed EXACTLY once
	if processingCount != 1 {
		t.Fatalf("expected processingCount to be 1, got %d (idempotency failed)", processingCount)
	}
}

