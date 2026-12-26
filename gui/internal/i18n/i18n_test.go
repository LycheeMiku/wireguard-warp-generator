package i18n

import (
	"reflect"
	"testing"
)

func TestDetectSystemLang(t *testing.T) {
	cases := []struct {
		langID uint16
		want   Lang
	}{
		{0x0804, LangZH}, // zh-CN
		{0x0404, LangZH}, // zh-TW
		{0x0C04, LangZH}, // zh-HK
		{0x0409, LangEN}, // en-US
		{0x0809, LangEN}, // en-GB
		{0x0411, LangEN}, // ja-JP
	}
	for _, tc := range cases {
		if got := DetectSystemLang(tc.langID); got != tc.want {
			t.Errorf("DetectSystemLang(0x%04x) = %v, want %v", tc.langID, got, tc.want)
		}
	}
}

func TestAllStringsNonEmpty(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    Strings
	}{
		{"ZH", Get(LangZH)},
		{"EN", Get(LangEN)},
	} {
		v := reflect.ValueOf(tc.s)
		typ := v.Type()
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).String() == "" {
				t.Errorf("%s.%s is empty", tc.name, typ.Field(i).Name)
			}
		}
	}
}
