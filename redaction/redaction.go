// Package redaction implements recursive PII and sensitive personal/health
// data redaction aligned with the Kenya Data Protection Act, 2019 (data
// minimization and secure audit logging).
package redaction

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

const redactedMarker = "[REDACTED]"

var sensitiveKeys = map[string]bool{
	"name": true, "full_name": true, "fullname": true, "given_name": true, "family_name": true,
	"national_id": true, "id_number": true, "id": true, "id_no": true, "idnumber": true,
	"nin": true, "ssn": true, "tin": true,
	"passport": true, "passport_number": true, "passport_no": true,
	"sha_number": true, "nhif": true, "nhif_number": true, "huduma_number": true,
	"phone": true, "phone_number": true, "mobile": true, "mobile_number": true,
	"telecom": true, "guardian_phone": true, "emergency_contact": true, "next_of_kin": true,
	"email": true, "email_address": true, "address": true, "physical_address": true, "postal_address": true,
	"birth_date": true, "birthdate": true, "dob": true,
	"diagnosis": true, "icd10": true, "medication": true, "clinical_notes": true,
	"password": true, "token": true, "access_token": true, "refresh_token": true, "signing_token": true,
	"secret": true, "api_key": true, "authorization": true,
	"kra_pin": true, "bank_account": true, "account_number": true, "mpesa_number": true,
	"text": true, "contact": true, "identifier": true, "guardian_name": true, "guardian_id": true,
	"patient_name": true, "client_name": true, "subject_name": true, "full_name_and_id": true,
	"selfie": true, "id_scan": true,
}

var (
	kenyaPhonePattern = regexp.MustCompile(`(\+?254|0)(7|1)\d{8}\b`)
	emailPattern      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	kraPINPattern     = regexp.MustCompile(`(?i)\b[AP]\d{9}[A-Z]\b`)
	nationalIDPattern = regexp.MustCompile(`\b\d{8}\b`)
)

var compactSensitiveKeys = func() map[string]bool {
	keys := make(map[string]bool, len(sensitiveKeys))
	for key := range sensitiveKeys {
		keys[strings.ReplaceAll(key, "_", "")] = true
	}
	return keys
}()

// sensitiveKey canonicalizes keys so "Full Name", "full-name", "FULL  NAME"
// and "full_name" are all treated as the same sensitive field.
func sensitiveKey(key string) bool {
	return compactSensitiveKeys[strings.ReplaceAll(values.Canonical(key), "_", "")]
}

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
	if strings.ContainsAny(out, "APap") {
		out = kraPINPattern.ReplaceAllString(out, "[REDACTED_KRA_PIN]")
	}
	if strings.ContainsAny(out, "0123456789") {
		out = nationalIDPattern.ReplaceAllString(out, "[REDACTED_ID]")
	}
	return out
}

type visit struct {
	typ reflect.Type
	ptr uintptr
	len int
}

// RedactValue recursively masks sensitive fields and patterns inside maps,
// slices, arrays, pointers and strings. Cycles are detected so arbitrary caller
// data structures cannot make this function recurse forever. Cyclic references
// are cleared, and values with custom JSON representations are scrubbed as JSON.
//
// Depth cap: structures nested deeper than ~256 levels are truncated to nil
// (a privacy-safe direction — PII can never leak through the cap, but
// harmless data below it is also dropped). Callers redacting untrusted
// deeply-nested payloads should treat nils at depth as truncation, not data.
func RedactValue(v any) any {
	return redact(v, make(map[visit]bool))
}

func redact(v any, seen map[visit]bool) any {
	if v == nil || len(seen) >= 256 {
		return nil
	}
	switch typed := v.(type) {
	case string:
		return RedactString(typed)
	case json.Number, time.Time:
		return v
	case map[string]any:
		return redactStringMap(typed, seen)
	case []any:
		if typed == nil {
			return typed
		}
		rv := reflect.ValueOf(typed)
		vst := visit{typ: rv.Type(), ptr: rv.Pointer(), len: len(typed)}
		if seen[vst] {
			return nil
		}
		seen[vst] = true
		defer delete(seen, vst)
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redact(item, seen)
		}
		return out
	}
	rv := reflect.ValueOf(v)
	if _, ok := v.(json.Marshaler); ok && (rv.Kind() != reflect.Pointer || !rv.IsNil()) {
		return redactEncoded(v, seen)
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return v
		}
		return redact(rv.Elem().Interface(), seen)
	case reflect.Pointer:
		if rv.IsNil() {
			return v
		}
		vst := visit{typ: rv.Type(), ptr: rv.Pointer()}
		if seen[vst] {
			return nil
		}
		seen[vst] = true
		defer delete(seen, vst)
		out := redact(rv.Elem().Interface(), seen)
		ptr := reflect.New(rv.Type().Elem())
		ptr.Elem().Set(coerce(out, rv.Type().Elem()))
		return ptr.Interface()
	case reflect.Map:
		if rv.IsNil() {
			return v
		}
		if rv.Type().Key().Kind() != reflect.String {
			return redactEncoded(v, seen)
		}
		vst := visit{typ: rv.Type(), ptr: rv.Pointer()}
		if seen[vst] {
			return nil
		}
		seen[vst] = true
		defer delete(seen, vst)
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			key := iter.Key().String()
			if sensitiveKey(key) {
				out.SetMapIndex(iter.Key(), markerOrZero(rv.Type().Elem()))
				continue
			}
			var val any
			if iter.Value().IsValid() && iter.Value().CanInterface() {
				val = redact(iter.Value().Interface(), seen)
			}
			out.SetMapIndex(iter.Key(), coerce(val, rv.Type().Elem()))
		}
		return out.Interface()
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice {
			if rv.IsNil() {
				return v
			}
			vst := visit{typ: rv.Type(), ptr: rv.Pointer(), len: rv.Len()}
			if seen[vst] {
				return nil
			}
			seen[vst] = true
			defer delete(seen, vst)
		}
		var out reflect.Value
		if rv.Kind() == reflect.Array {
			out = reflect.New(rv.Type()).Elem()
		} else {
			out = reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		}
		for i := 0; i < rv.Len(); i++ {
			var val any
			if rv.Index(i).CanInterface() {
				val = redact(rv.Index(i).Interface(), seen)
			}
			out.Index(i).Set(coerce(val, rv.Type().Elem()))
		}
		return out.Interface()
	case reflect.Struct:
		return redactEncoded(v, seen)
	case reflect.String:
		return reflect.ValueOf(RedactString(rv.String())).Convert(rv.Type()).Interface()
	default:
		return v
	}
}

func redactEncoded(v any, seen map[visit]bool) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var payload any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return nil
	}
	return redact(payload, seen)
}

// markerOrZero inserts the redaction marker when the map value type can hold a
// string, and otherwise clears the field rather than leaving the original PII.
func markerOrZero(elem reflect.Type) reflect.Value {
	marker := reflect.ValueOf(redactedMarker)
	if marker.Type().AssignableTo(elem) {
		return marker
	}
	if marker.Type().ConvertibleTo(elem) {
		return marker.Convert(elem)
	}
	return reflect.Zero(elem)
}

// coerce restores the container's element type or clears an incompatible field.
func coerce(redacted any, elem reflect.Type) reflect.Value {
	if redacted != nil {
		rv := reflect.ValueOf(redacted)
		if rv.Type().AssignableTo(elem) {
			return rv
		}
		if rv.CanConvert(elem) {
			return rv.Convert(elem)
		}
	}
	return reflect.Zero(elem)
}

func redactStringMap(in map[string]any, seen map[visit]bool) map[string]any {
	if in == nil {
		return nil
	}
	vst := visit{typ: reflect.TypeOf(in), ptr: reflect.ValueOf(in).Pointer()}
	if seen[vst] {
		return nil
	}
	seen[vst] = true
	defer delete(seen, vst)
	out := make(map[string]any, len(in))
	for k, v := range in {
		if sensitiveKey(k) {
			out[k] = redactedMarker
			continue
		}
		out[k] = redact(v, seen)
	}
	return out
}

// RedactMap returns a deep-cloned map with all sensitive keys and embedded Kenya PII patterns masked.
func RedactMap(in map[string]any) map[string]any {
	return redactStringMap(in, make(map[visit]bool))
}

// RedactJSON parses raw JSON, redacts sensitive keys/patterns recursively, and returns compacted JSON.
// If raw is not a JSON object/array, it falls back to RedactString.
func RedactJSON(raw []byte) []byte {
	if json.Valid(raw) {
		var payload any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&payload); err == nil {
			b, err := json.Marshal(RedactValue(payload))
			if err == nil {
				return b
			}
		}
	}
	return []byte(RedactString(string(raw)))
}
