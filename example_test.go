package cors

import (
	"github.com/go-netcore/ginject"
)

var services ginject.IServiceCollection

func ExampleAddCors() {
	AddCors(func(options *Options) {
		options.AddDefaultPolicy(func(builder *PolicyBuilder) {
			// allowed any
			builder.OriginAllowed(func(s string) bool {
				return true
			}).AllowAnyHeader().AllowAnyMethod().AllowCredentials()
		})
	}, services)
}
