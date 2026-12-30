package cozyplane

import "reflect"

// memSize estimates the memory v takes, following pointers, strings and slices.
//
// The size on the wire says little about it: an empty string in a TXT record is one byte there and 16 in memory.
func memSize(v any) int {
	rv := reflect.ValueOf(v)
	return int(rv.Type().Size()) + referenced(rv)
}

// referenced is the memory v refers to, without v itself.
func referenced(v reflect.Value) int {
	n := 0
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			n = int(v.Elem().Type().Size()) + referenced(v.Elem())
		}
	case reflect.String:
		n = v.Len()
	case reflect.Slice:
		n = v.Len() * int(v.Type().Elem().Size())
		if hasReferences(v.Type().Elem().Kind()) {
			for i := range v.Len() {
				n += referenced(v.Index(i))
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			n += referenced(v.Field(i))
		}
	}
	return n
}

func hasReferences(k reflect.Kind) bool {
	switch k {
	case reflect.Pointer, reflect.Interface, reflect.String, reflect.Slice, reflect.Struct:
		return true
	}
	return false
}
