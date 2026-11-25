package otterv1

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestCallMediaRoundTrip(t *testing.T) {
	id := bytes.Repeat([]byte{9}, 16)
	in := &CallMessage{CallId: id, Kind: &CallMessage_Media{Media: &CallMedia{CameraOn: true, Paused: true}}}
	raw, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out CallMessage
	if err := proto.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.GetCallId(), id) || !out.GetMedia().GetCameraOn() || !out.GetMedia().GetPaused() {
		t.Fatalf("round trip lost data: %v", &out)
	}
	if n := (&CallMessage{}).ProtoReflect().Descriptor().Fields().ByName("media").Number(); n != 6 {
		t.Fatalf("CallMessage.media must be field 6, is %d", n)
	}
}
