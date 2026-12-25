package command_test

import (
	"context"
	"testing"

	"github.com/GFW-knocker/Xray-core/app/dispatcher"
	"github.com/GFW-knocker/Xray-core/app/log"
	. "github.com/GFW-knocker/Xray-core/app/log/command"
	"github.com/GFW-knocker/Xray-core/app/proxyman"
	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/core"
)

func TestLoggerRestart(t *testing.T) {
	v, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&log.Config{}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
	})
	common.Must(err)
	common.Must(v.Start())

	server := &LoggerServer{
		Logger: v.Logger(),
	}
	common.Must2(server.RestartLogger(context.Background(), &RestartLoggerRequest{}))
}
