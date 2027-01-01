package version

import "fmt"

const (
	Major byte = 27
	Minor byte = 1
	Patch byte = 1
)

func String() string {
	return fmt.Sprintf("%d.%d.%d", Major, Minor, Patch)
}
