package peer

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestDefaultSettings(t *testing.T) {
	got := DefaultSettings()
	want := Settings{
		ControlKeepAlive: 50 * time.Second,
		RemovalClose:     10 * time.Second,
		NodeStop:         5 * time.Second,
		RecoveryWait:     60 * time.Second,
	}
	if got != want {
		t.Errorf("DefaultSettings() = %+v, want %+v", got, want)
	}
	if err := got.validate(); err != nil {
		t.Errorf("defaults do not validate: %v", err)
	}
}

func TestSettingsValidate(t *testing.T) {
	// Each field is set to 0 and to a negative value in turn; the error must name that field.
	fieldNames := []string{"ControlKeepAlive", "RemovalClose", "NodeStop", "RecoveryWait"}
	for i, name := range fieldNames {
		for _, bad := range []time.Duration{0, -time.Second} {
			s := DefaultSettings()
			reflect.ValueOf(&s).Elem().Field(i).SetInt(int64(bad))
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
