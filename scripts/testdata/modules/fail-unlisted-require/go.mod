module example.com/m

go 1.27.0

require example.com/a v1.0.0
require example.com/d v1.0.0

require (
	example.com/b v1.2.0
	example.com/c v0.1.0 // indirect
)
