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

func TestCallVideoCapabilityRoundTrip(t *testing.T) {
	in := &CallMessage{Kind: &CallMessage_Offer{Offer: &CallOffer{Sdp: "o", Video: true, AddVideo: true}}}
	raw, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out CallMessage
	if err := proto.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !out.GetOffer().GetVideo() || !out.GetOffer().GetAddVideo() || out.GetOffer().GetRestart() {
		t.Fatalf("offer round trip lost data: %v", &out)
	}
	ans := &CallMessage{Kind: &CallMessage_Answer{Answer: &CallAnswer{Sdp: "a", Video: true}}}
	raw, err = proto.Marshal(ans)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := proto.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !out.GetAnswer().GetVideo() {
		t.Fatalf("answer round trip lost video: %v", &out)
	}
	offer := (&CallOffer{}).ProtoReflect().Descriptor().Fields()
	if offer.ByName("video").Number() != 3 || offer.ByName("add_video").Number() != 4 {
		t.Fatal("CallOffer.video must be 3, add_video 4")
	}
	if (&CallAnswer{}).ProtoReflect().Descriptor().Fields().ByName("video").Number() != 2 {
		t.Fatal("CallAnswer.video must be 2")
	}
}
