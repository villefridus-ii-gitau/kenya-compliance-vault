// Package redaction implements recursive PII and sensitive personal/health
// data redaction aligned with the Kenya Data Protection Act, 2019 (data
// minimization and secure audit logging).
package redaction

import (
	"encoding/json"
	"regexp"
	"strings"
)

const redactedMarker = "[REDACTED]"

var sensitiveKeys = map[string]bool{
	"name": true, "full_name": true, "fullname": true, "given_name": true, "family_name": true,
	"national_id": true, "id_number": true, "passport": true, "passport_number": true,
	"sha_number": true, "nhif": true, "nhif_number": true, "huduma_number": true,
	"phone": true, "phone_number": true, "mobile": true, "telecom": true,
	"email": true, "email_address": true, "address": true, "physical_address": true,
	"birth_date": true, "birthdate": true, "dob": true,
	"diagnosis": true, "icd10": true, "medication": true, "clinical_notes": true,
	"password": true, "token": true, "secret": true, "api_key": true, "authorization": true,
	"kra_pin": true, "bank_account": true, "mpesa_number": true,
	"text": true, "contact": true, "identifier": true, "guardian_name": true, "guardian_id": true,
}

var (
	kenyaPhonePattern = regexp.MustCompile(`(\+?254|0)(7|1)\d{8}\b`)
	emailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	kraPINPattern     = regexp.MustCompile(`\b[AP]\d{9}[A-Z]\b`)
	nationalIDPattern = regexp.MustCompile(`\b\d{8}\b`)
)

// RedactString scrubs Kenyan phone numbers, emails, KRA PINs, and 8-digit national IDs from free text.
//
// Cheap character checks skip regular-expression work on strings that cannot
// possibly match a pattern; this matters because every audit event and API
// payload is passed through here.
func RedactString(s string) string {
	out := s
	if strings.Contains(out, "@") {
		out = emailPattern.ReplaceAllString(out, "[REDACTED_EMAIL]")
	}
	if strings.ContainsAny(out, "02") {
		out = kenyaPhonePattern.ReplaceAllString(out, "[REDACTED_PHONE]")
	}
	if strings.ContainsAny(out, "AP") {
		out = kraPINPattern.ReplaceAllString(out, "[REDACTED_KRA_PIN]")
	}
	if strings.ContainsAny(out, "0123456789") {
		out = nationalIDPattern.ReplaceAllString(out, "[REDACTED_ID]")
	}
	return out
}

// RedactValue recursively masks sensitive fields and patterns inside maps, slices, and strings.
func RedactValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return RedactMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = RedactValue(item)
		}
		return out
	case string:
		return RedactString(typed)
	default:
		return v
	}
}

// RedactMap returns a deep-cloned map with all sensitive keys and embedded Kenya PII patterns masked.
func RedactMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if sensitiveKeys[strings.ToLower(strings.TrimSpace(k))] {
			out[k] = redactedMarker
			continue
		}
		out[k] = RedactValue(v)
	}
	return out
}

// RedactJSON parses raw JSON, redacts sensitive keys/patterns recursively, and returns compacted JSON.
// If raw is not a JSON object/array, it falls back to RedactString.
func RedactJSON(raw []byte) []byte {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		redacted := RedactMap(obj)
		b, _ := json.Marshal(redacted)
		return b
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err == nil {
		redacted := RedactValue(arr)
		b, _ := json.Marshal(redacted)
		return b
	}
	return []byte(RedactString(string(raw)))
}
