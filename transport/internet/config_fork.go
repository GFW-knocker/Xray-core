package internet

import "github.com/GFW-knocker/Xray-core/common/serial"

// currentSettings returns settings under the message name this core knows.
//
// GFW-knocker: upstream renamed the package of the RAW transport, and with it
// the message its settings are sent as (#7582). Panels build that message with
// the core they were compiled with and send it over the API, so the old name
// has to keep working. The fields are the same.
func currentSettings(settings *serial.TypedMessage) *serial.TypedMessage {
	if settings.GetType() == "xray.transport.internet.tcp.Config" {
		return &serial.TypedMessage{Type: "xray.transport.internet.raw.Config", Value: settings.GetValue()}
	}
	return settings
}
