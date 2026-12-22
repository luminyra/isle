package isle_test

import (
	"errors"
	"fmt"
	"time"

	"github.com/luminyra/isle"
)

func ExampleSpec_Validate() {
	spec := isle.Spec{
		Request: "req", Template: "v1", Image: "demo",
		CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(time.Minute),
		Require: isle.Capabilities{Network: "restricted"},
	}
	available := isle.Capabilities{Isolation: "container", Commands: true}
	fmt.Println(errors.Is(spec.Validate(available), isle.ErrUnsupported))
	spec.Require = isle.Capabilities{Commands: true}
	fmt.Println(spec.Validate(available) == nil)
	// Output:
	// true
	// true
}
