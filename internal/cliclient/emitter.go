package cliclient

import "context"

// ProgressEmitter reports incremental transfer/execution progress. Total is
// optional (nil when the work has no known upper bound).
type ProgressEmitter func(progress float64, total *float64, message string)

type progressEmitterKey struct{}

// EmitterFromContext returns the progress emitter installed for the current
// call, or a no-op emitter when none is installed.
func EmitterFromContext(ctx context.Context) ProgressEmitter {
	if e, ok := ctx.Value(progressEmitterKey{}).(ProgressEmitter); ok && e != nil {
		return e
	}
	return func(_ float64, _ *float64, _ string) {}
}

// WithEmitter installs e as the progress emitter on ctx (used by CLI
// commands such as `get --progress` and `put --progress`).
func WithEmitter(ctx context.Context, e ProgressEmitter) context.Context {
	return context.WithValue(ctx, progressEmitterKey{}, e)
}
