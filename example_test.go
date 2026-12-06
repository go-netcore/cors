package cors

import (
	"fmt"

	"github.com/go-netcore/core"
	"github.com/go-netcore/ginject"
	coreoptions "github.com/go-netcore/options"
)

func ExampleAddCors() {
	services := core.New[*ginject.ServiceCollection]()
	AddCors(func(options *Options) {
		options.AddDefaultPolicy(func(builder *PolicyBuilder) {
			// allowed any
			builder.OriginAllowed(func(s string) bool {
				return true
			}).AllowAnyHeader().AllowAnyMethod().AllowCredentials()
		})
	}, services)

	provider := services.BuildServiceProvider(nil)
	configured := ginject.GetRequiredService[coreoptions.IOptions[*Options]](provider).Value()
	fmt.Println(configured.GetPolicy(configured.DefaultPolicyName().Get()) != nil)
	// Output: true
}
