package peer

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

// settingNames lists every field of Settings. A new field must be added here and in validate.
var settingNames = []string{
	"CodeLifetime", "ListRefresh", "ControlKeepAlive", "RemovalClose", "NodeStop", "RecoveryWait",
	"RegionTimeout", "EarlierRegionRetry", "PathLost",
	"RetryFirst", "RetryMax", "RetryVariation", "RetryReset", "RetryNodeEnd", "RelayRate", "RelayWindow",
	"AnnounceInterval",
}

func TestDefaultSettings(t *testing.T) {
	got := DefaultSettings()
	want := Settings{
		CodeLifetime:       10 * time.Minute,
		ListRefresh:        24 * time.Hour,
		ControlKeepAlive:   50 * time.Second,
		RemovalClose:       10 * time.Second,
		NodeStop:           5 * time.Second,
		RecoveryWait:       60 * time.Second,
		RegionTimeout:      10 * time.Second,
		EarlierRegionRetry: 10 * time.Minute,
		PathLost:           30 * time.Second,
		RetryFirst:         time.Second,
		RetryMax:           5 * time.Minute,
		RetryVariation:     20,
		RetryReset:         time.Minute,
		RetryNodeEnd:       10 * time.Second,
		RelayRate:          256 * 1024,
		RelayWindow:        10 * time.Second,
		AnnounceInterval:   60 * time.Second,
	}
	if got != want {
		t.Errorf("DefaultSettings() = %+v, want %+v", got, want)
	}
	if err := got.validate(); err != nil {
		t.Errorf("defaults do not validate: %v", err)
	}
}

// TestSettingsFieldsListed fails when Settings has a field that settingNames does not name.
func TestSettingsFieldsListed(t *testing.T) {
	typ := reflect.TypeOf(Settings{})
	if typ.NumField() != len(settingNames) {
		t.Fatalf("Settings has %d fields, settingNames lists %d", typ.NumField(), len(settingNames))
	}
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if !slices.Contains(settingNames, name) {
			t.Errorf("Settings.%s is not in settingNames", name)
		}
	}
}

func TestSettingsValidate(t *testing.T) {
	// Each field is set to 0 and to a negative value in turn; the error must name that field.
	for _, name := range settingNames {
		for _, bad := range []int64{0, -1} {
			s := DefaultSettings()
			reflect.ValueOf(&s).Elem().FieldByName(name).SetInt(bad)
			err := s.validate()
			if err == nil {
				t.Fatalf("%s = %v: validate gave no error", name, bad)
			}
			var pe *Error
			if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
				t.Errorf("%s = %v: error %v, want code %s", name, bad, err, CodeInvalidArgument)
			}
			if want := "setting " + name + " must be above 0"; err.Error() != "peer: INVALID_ARGUMENT: "+want {
				t.Errorf("%s = %v: error text %q, want it to name the field", name, bad, err.Error())
			}
		}
	}
	if err := (Settings{}).validate(); err == nil {
		t.Error("zero Settings validate without error")
	}
}

// TestSettingsRetryRules checks the two rules that come after the above-0 check (N-46, N-47):
// RetryMax below RetryFirst, and RetryVariation above 100 percent.
func TestSettingsRetryRules(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Settings)
		want   string // error text after "peer: INVALID_ARGUMENT: "; empty when valid
	}{
		{"RetryMax equal to RetryFirst", func(s *Settings) { s.RetryMax = s.RetryFirst }, ""},
		{"RetryMax below RetryFirst", func(s *Settings) { s.RetryMax = s.RetryFirst - time.Millisecond }, "setting RetryMax (999ms) is below RetryFirst (1s)"},
		{"RetryVariation 100 percent", func(s *Settings) { s.RetryVariation = 100 }, ""},
		{"RetryVariation above 100 percent", func(s *Settings) { s.RetryVariation = 101 }, "setting RetryVariation is 101, must be at most 100 percent"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := DefaultSettings()
			c.change(&s)
			err := s.validate()
			if c.want == "" {
				if err != nil {
					t.Fatalf("validate: %v", err)
				}
				return
			}
			var pe *Error
			if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
				t.Fatalf("error %v, want code %s", err, CodeInvalidArgument)
			}
			if err.Error() != "peer: INVALID_ARGUMENT: "+c.want {
				t.Errorf("error text %q, want %q", err.Error(), "peer: INVALID_ARGUMENT: "+c.want)
			}
		})
	}
}

func TestSystemClockNow(t *testing.T) {
	var clock Clock = systemClock{}
	if clock.Now().IsZero() {
		t.Fatal("system clock gives the zero time")
	}
}

func TestSystemClockFires(t *testing.T) {
	fired := make(chan struct{})
	var clock Clock = systemClock{}
	stop := clock.AfterFunc(time.Nanosecond, func() { close(fired) })
	defer stop()
	select {
	case <-fired:
	case <-time.After(10 * time.Second):
		t.Fatal("the timer of systemClock did not fire")
	}
}

func TestSystemClockStop(t *testing.T) {
	called := make(chan struct{}, 1)
	stop := systemClock{}.AfterFunc(time.Hour, func() { called <- struct{}{} })
	if !stop() {
		t.Error("stop before the call reported false")
	}
	if stop() {
		t.Error("a second stop reported true")
	}
	select {
	case <-called:
		t.Error("the stopped timer called f")
	default:
	}
}
