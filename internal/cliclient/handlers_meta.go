package cliclient

import (
	"context"
	"fmt"

	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/proto"
)

// Capabilities sends a FrameTypeCapabilitiesRequest to the daemon and returns
// its typed policy snapshot, guaranteeing non-nil slice fields.
func (r *Router) Capabilities(ctx context.Context) (capabilities.Capabilities, error) {
	reqID := newReqID()
	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeCapabilitiesRequest, ReqID: reqID}); err != nil {
		return capabilities.Capabilities{}, networkError(err)
	}

	select {
	case <-ctx.Done():
		return capabilities.Capabilities{}, requestContextError(ctx)
	case f, ok := <-ch:
		if !ok {
			return capabilities.Capabilities{}, r.closedCallError()
		}
		switch f.Type {
		case proto.FrameTypeCapabilitiesResponse:
			caps, err := capabilities.Decode(f.Payload)
			if err != nil {
				return capabilities.Capabilities{}, errcode.New("bad_payload", err.Error())
			}
			if caps.EnvAllowlist == nil {
				caps.EnvAllowlist = []string{}
			}
			if caps.ForbiddenPorts == nil {
				caps.ForbiddenPorts = []int{}
			}
			return caps, nil
		case proto.FrameTypeError:
			return capabilities.Capabilities{}, toolFrameError("capabilities", f)
		default:
			return capabilities.Capabilities{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame type %d", f.Type))
		}
	}
}
