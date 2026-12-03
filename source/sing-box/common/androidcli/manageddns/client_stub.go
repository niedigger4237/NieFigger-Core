//go:build !android || !cgo || !nf_root_android_dns
package manageddns
import "errors"
func Start(home string, enabled bool) (func(), error) {
 if enabled { return nil, errors.New("managed Android system DNS not supported") }
 return func(){}, nil
}
func ExitCode() int { return 0 }
