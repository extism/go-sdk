package extism

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	observe "github.com/dylibso/observe-sdk/go"
	"github.com/dylibso/observe-sdk/go/adapter/stdout"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/experimental"
	"github.com/tetratelabs/wazero/experimental/logging"
	"github.com/tetratelabs/wazero/sys"
)

func TestWasmUrl(t *testing.T) {
	url := "https://raw.githubusercontent.com/extism/extism/main/wasm/code.wasm"
	wasm := WasmUrl{
		Url:  url,
		Name: "code",
		Hash: "0c1779c48f56f94b3e3624d76f55e38215870c59ccb3d41f6ba8b2bc22f218f5",
	}

	manifest := Manifest{
		Wasm:         []Wasm{wasm},
		Config:       make(map[string]string),
		AllowedHosts: []string{},
		AllowedPaths: make(map[string]string),
	}

	_, ok := pluginInstance(t, manifest)
	assert.True(t, ok, "Plugin must be succussfuly created")
}

func TestHashMismatch(t *testing.T) {
	wasm := WasmFile{
		Path: "wasm/alloc.wasm",
		Name: "code",
		Hash: "------",
	}

	manifest := Manifest{
		Wasm:         []Wasm{wasm},
		Config:       make(map[string]string),
		AllowedHosts: []string{},
		AllowedPaths: make(map[string]string),
	}

	ctx := context.Background()
	//config := wasiPluginConfig()

	_, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi: true,
	}, nil)

	assert.NotNil(t, err, "Plugin must fail")
}

func TestFunctionExsits(t *testing.T) {
	manifest := manifest("alloc.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		assert.True(t, plugin.FunctionExists("run_test"))
		assert.False(t, plugin.FunctionExists("i_dont_exist"))
	}
}

func TestFailOnUnknownFunction(t *testing.T) {
	manifest := manifest("alloc.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		_, _, err := plugin.Call("i_dont_exist", []byte{})
		assert.NotNil(t, err, "Call to unknwon function must fail")
	}
}

func TestCallFunction(t *testing.T) {
	manifest := manifest("count_vowels.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		cases := map[string]int{
			"hello world": 3,
			"aaaaaa":      6,
			"":            0,
			"bbbbbbb":     0,
		}

		for input, expected := range cases {
			exit, output, err := plugin.Call("count_vowels", []byte(input))

			if assertCall(t, err, exit) {
				var actual map[string]int
				json.Unmarshal(output, &actual)

				assert.Equal(t, expected, actual["count"], "'%s' contains %v vowels", input, expected)
			}
		}
	}
}

func TestCallFunctionMultipleInstances(t *testing.T) {
	ctx := context.Background()
	manifest := manifest("alloc.wasm")
	plugin := plugin(t, manifest)

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			instance, err := plugin.Instance(ctx, PluginInstanceConfig{})
			require.NoError(t, err)
			defer func() {
				require.NoError(t, instance.Close(ctx))
			}()

			exit, _, err := instance.Call("run_test", []byte{})
			assertCall(t, err, exit)
		}()
	}
	wg.Wait()
}

func TestClosePlugin(t *testing.T) {
	manifest := manifest("alloc.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {

		exit, _, err := plugin.Call("run_test", []byte{})
		assertCall(t, err, exit)

		err = plugin.Close(context.Background())
		if err != nil {
			t.Errorf("Close must not return an error: %v", err)
		}

		_, _, err = plugin.Call("run_test", []byte{})
		assert.NotNil(t, err, "Call must fail after plugin was closed")
	}
}

func TestAlloc(t *testing.T) {
	manifest := manifest("alloc.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, _, err := plugin.Call("run_test", []byte{})

		assertCall(t, err, exit)
	}
}

func TestConfig(t *testing.T) {

	params := map[string]string{
		"hello": `{"config": "hello"}`,
		"":      `{"config": "<unset by host>"}`,
	}

	for k, v := range params {
		manifest := manifest("config.wasm")

		if k != "" {
			manifest.Config["thing"] = k
		}

		if plugin, ok := pluginInstance(t, manifest); ok {
			defer plugin.Close(context.Background())

			exit, output, err := plugin.Call("run_test", []byte{})

			if assertCall(t, err, exit) {
				actual := string(output)
				expected := v

				assert.Equal(t, expected, actual)
			}
		}
	}
}

func TestFail(t *testing.T) {
	manifest := manifest("fail.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, _, err := plugin.Call("run_test", []byte{})

		assert.Equal(t, uint32(1), exit, "Exit code must be 1")
		assert.Equal(t, "Some error message", err.Error())
	}
}

func TestHello(t *testing.T) {
	manifest := manifest("hello.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := "Hello, world!"

			assert.Equal(t, expected, actual)
		}
	}
}

func TestExit(t *testing.T) {
	cases := map[string]uint32{
		"-1":  0xffffffff, // NOTE: wazero doesn't support negative exit codes
		"500": 500,
		"abc": 1,
		"":    2,
	}

	for config, expected := range cases {
		manifest := manifest("exit.wasm")

		if plugin, ok := pluginInstance(t, manifest); ok {
			defer plugin.Close(context.Background())

			if config != "" {
				plugin.Config["code"] = config
			}

			actual, _, err := plugin.Call("_start", []byte{})

			if actual != 0 {
				assert.NotNil(t, err, fmt.Sprintf("err can't be nil. config: %v", config))
			}

			assert.Equal(t, expected, actual, fmt.Sprintf("exit must be %v. config: '%v'", expected, config))
		}
	}
}

func TestHost_simple(t *testing.T) {
	manifest := manifest("host.wasm")

	mult := NewHostFunctionWithStack(
		"mult",
		func(ctx context.Context, plugin *CurrentPlugin, stack []uint64) {
			a := DecodeI32(stack[0])
			b := DecodeI32(stack[1])

			stack[0] = EncodeI32(a * b)
		},
		[]ValueType{ValueTypePTR, ValueTypePTR},
		[]ValueType{ValueTypePTR},
	)

	if plugin, ok := pluginInstance(t, manifest, mult); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := "42 x 2 = 84"

			assert.Equal(t, expected, actual)
		}
	}
}

func TestHost_memory(t *testing.T) {
	manifest := manifest("host_memory.wasm")

	mult := NewHostFunctionWithStack(
		"to_upper",
		func(ctx context.Context, plugin *CurrentPlugin, stack []uint64) {
			offset := stack[0]
			buffer, err := plugin.ReadBytes(offset)
			if err != nil {
				panic(err)
			}

			result := bytes.ToUpper(buffer)
			plugin.Logf(LogLevelDebug, "Result: %s", result)

			plugin.Free(offset)

			offset, err = plugin.WriteBytes(result)
			if err != nil {
				panic(err)
			}

			stack[0] = offset
		},
		[]ValueType{ValueTypePTR},
		[]ValueType{ValueTypePTR},
	)

	mult.SetNamespace("host")

	if plugin, ok := pluginInstance(t, manifest, mult); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("run_test", []byte("Frodo"))

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := "HELLO FRODO!"

			assert.Equal(t, expected, actual)
		}
	}
}

func TestHost_multiple(t *testing.T) {
	manifest := manifest("host_multiple.wasm")

	green_message := NewHostFunctionWithStack(
		"hostGreenMessage",
		func(ctx context.Context, plugin *CurrentPlugin, stack []uint64) {
			offset := stack[0]
			input, err := plugin.ReadString(offset)

			if err != nil {
				fmt.Println("🥵", err.Error())
				panic(err)
			}

			message := "🟢:" + string(input)
			offset, err = plugin.WriteString(message)

			if err != nil {
				fmt.Println("🥵", err.Error())
				panic(err)
			}

			stack[0] = offset
		},
		[]ValueType{ValueTypePTR},
		[]ValueType{ValueTypePTR},
	)

	purple_message := NewHostFunctionWithStack(
		"hostPurpleMessage",
		func(ctx context.Context, plugin *CurrentPlugin, stack []uint64) {
			offset := stack[0]
			input, err := plugin.ReadString(offset)

			if err != nil {
				fmt.Println("🥵", err.Error())
				panic(err)
			}

			message := "🟣:" + string(input)
			offset, err = plugin.WriteString(message)

			if err != nil {
				fmt.Println("🥵", err.Error())
				panic(err)
			}

			stack[0] = offset
		},
		[]ValueType{ValueTypePTR},
		[]ValueType{ValueTypePTR},
	)

	hostFunctions := []HostFunction{
		purple_message,
		green_message,
	}

	ctx := context.Background()
	p, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi: true,
	}, hostFunctions)
	if err != nil {
		panic(err)
	}

	pluginInst, err := p.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})
	if err != nil {
		panic(err)
	}

	_, res, err := pluginInst.Call(
		"say_green",
		[]byte("John Doe"),
	)
	assert.Equal(t, "🟢:🫱 Hey from say_green John Doe", string(res))

	_, res, err = pluginInst.Call(
		"say_purple",
		[]byte("Jane Doe"),
	)
	assert.Equal(t, "🟣:👋 Hello from say_purple Jane Doe", string(res))
}

func TestHTTP_allowed(t *testing.T) {
	manifest := manifest("http.wasm")
	manifest.AllowedHosts = []string{"jsonplaceholder.*.com"}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := `
{
	"userId": 1,
	"id": 1,
	"title": "delectus aut autem",
	"completed": false
}`

			assert.JSONEq(t, expected, actual)
		}
	}
}

func TestHTTP_denied(t *testing.T) {
	allowed := []string{
		"", // If no allowed hosts are defined, then all requests are denied
		"google.*"}

	for _, url := range allowed {
		manifest := manifest("http.wasm")
		if url != "" {
			manifest.AllowedHosts = []string{url}
		}

		if plugin, ok := pluginInstance(t, manifest); ok {
			defer plugin.Close(context.Background())

			exit, _, err := plugin.Call("run_test", []byte{})

			assert.Equal(t, uint32(1), exit, "HTTP Request must fail")
			assert.Contains(t, err.Error(), "HTTP request to 'https://jsonplaceholder.typicode.com/todos/1' is not allowed")
		}
	}
}

func TestHTTPHeaders_allowed(t *testing.T) {
	manifest := manifest("http_headers.wasm")
	manifest.AllowedHosts = []string{"extism.org"}

	if plugin, ok := pluginInstanceHttpHeaders(t, manifest); ok {
		defer plugin.Close(context.Background())

		req, _ := json.Marshal(map[string]string{
			"url": "https://extism.org",
		})

		exit, output, err := plugin.Call("http_get", req)

		if assertCall(t, err, exit) {
			headers := map[string]string{}
			err = json.Unmarshal(output, &headers)
			if err != nil {
				t.Error(err)
			}
			assert.Equal(t, "text/html; charset=utf-8", headers["content-type"])
		}
	}
}

func TestHTTPHeaders_denied(t *testing.T) {
	manifest := manifest("http_headers.wasm")
	manifest.AllowedHosts = []string{"extism.org"}

	ctx := context.Background()
	if plugin, ok := pluginInstance(t, manifest); ok {

		defer plugin.Close(ctx)

		req, _ := json.Marshal(map[string]string{
			"url": "https://extism.org",
		})

		exit, output, err := plugin.Call("http_get", req)

		if assertCall(t, err, exit) {
			assert.Equal(t, output, []byte("{}"))

		}
	}
}

func TestLog_default(t *testing.T) {
	manifest := manifest("log.wasm")

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer func() {
		log.SetOutput(os.Stderr)
	}()

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		SetLogLevel(LogLevelWarn) // Only warn and error logs should be printed to the console
		exit, _, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			logs := buf.String()
			assert.Contains(t, logs, "this is a warning log")
			assert.Contains(t, logs, "this is an error log")
			assert.NotContains(t, logs, "this is a trace log")
			assert.NotContains(t, logs, "this is a debug log")
			assert.NotContains(t, logs, "this is an info log")
		}
	}
}

func TestLog_custom(t *testing.T) {
	manifest := manifest("log.wasm")

	type LogEntry struct {
		message string
		level   LogLevel
	}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		var actual strings.Builder

		var fmtLogMessage = func(level LogLevel, message string) string {
			return fmt.Sprintf("%s: %s\n", level.String(), message)
		}

		plugin.SetLogger(func(level LogLevel, message string) {
			actual.WriteString(fmtLogMessage(level, message))
			switch level {
			case LogLevelDebug:
				assert.Equal(t, level.String(), "DEBUG")
			case LogLevelInfo:
				assert.Equal(t, level.String(), "INFO")
			case LogLevelWarn:
				assert.Equal(t, level.String(), "WARN")
			case LogLevelError:
				assert.Equal(t, level.String(), "ERROR")
			case LogLevelTrace:
				assert.Equal(t, level.String(), "TRACE")
			}
		})

		SetLogLevel(LogLevelTrace)

		exit, _, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			expected := []LogEntry{
				{message: "this is a trace log", level: LogLevelTrace},
				{message: "this is a debug log", level: LogLevelDebug},
				{message: "this is an info log", level: LogLevelInfo},
				{message: "this is a warning log", level: LogLevelWarn},
				{message: "this is an error log", level: LogLevelError},
			}
			actualLogs := actual.String()
			for _, log := range expected {
				assert.Contains(t, actualLogs, fmtLogMessage(log.level, log.message))
			}
		}

		SetLogLevel(LogLevelWarn)
		actual.Reset()

		exit, _, err = plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			expected := []LogEntry{
				{message: "this is a warning log", level: LogLevelWarn},
				{message: "this is an error log", level: LogLevelError},
			}
			expectedNot := []LogEntry{
				{message: "this is a trace log", level: LogLevelTrace},
				{message: "this is a debug log", level: LogLevelDebug},
				{message: "this is an info log", level: LogLevelInfo},
			}
			actualLogs := actual.String()
			for _, log := range expected {
				assert.Contains(t, actualLogs, fmtLogMessage(log.level, log.message))
			}
			for _, log := range expectedNot {
				assert.NotContains(t, actualLogs, fmtLogMessage(log.level, log.message))
			}
		}
	}
}

func TestTimeout(t *testing.T) {
	manifest := manifest("sleep.wasm")
	manifest.Timeout = 100            // 100ms
	manifest.Config["duration"] = "3" // sleep for 3 seconds

	config := PluginConfig{
		EnableWasi: true,
	}

	plugin, err := NewCompiledPlugin(context.Background(), manifest, config, nil)
	if err != nil {
		t.Errorf("Could not create plugin: %v", err)
	}

	instance, err := plugin.Instance(context.Background(), PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})

	defer instance.Close(context.Background())

	exit, _, err := instance.Call("run_test", []byte{})

	assert.Equal(t, sys.ExitCodeDeadlineExceeded, exit, "Exit code must be `sys.ExitCodeDeadlineExceeded`")
	assert.Equal(t, "module closed with context deadline exceeded", err.Error())
}

func TestCancel(t *testing.T) {
	manifest := manifest("sleep.wasm")
	manifest.Config["duration"] = "3" // sleep for 3 seconds

	ctx := context.Background()

	plugin, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi:    true,
		RuntimeConfig: wazero.NewRuntimeConfig().WithCloseOnContextDone(true),
	}, nil)
	if err != nil {
		t.Errorf("Could not create plugin: %v", err)
	}
	defer plugin.Close(ctx)

	instance, err := plugin.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})
	if err != nil {
		t.Errorf("Could not create plugin instance: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	exit, _, err := instance.CallWithContext(ctx, "run_test", []byte{})

	assert.Equal(t, sys.ExitCodeContextCanceled, exit, "Exit code must be `sys.ExitCodeContextCanceled`")
	assert.Equal(t, "module closed with context canceled", err.Error())
}

func TestVar(t *testing.T) {
	manifest := manifest("var.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		plugin.Var["a"] = uintToLEBytes(10)

		exit, _, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			actual := uintFromLEBytes(plugin.Var["a"])
			expected := uint(20)

			assert.Equal(t, expected, actual)
		}

		exit, _, err = plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			actual := uintFromLEBytes(plugin.Var["a"])
			expected := uint(40)

			assert.Equal(t, expected, actual)
		}
	}

}

func TestNoVars(t *testing.T) {
	manifest := manifest("var.wasm")
	manifest.Memory = &ManifestMemory{MaxVarBytes: 0}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		plugin.Var["a"] = uintToLEBytes(10)

		_, _, err := plugin.Call("run_test", []byte{})

		if err == nil {
			t.Fail()
		}
	}

}

func TestFS(t *testing.T) {
	manifest := manifest("fs.wasm")
	manifest.AllowedPaths = map[string]string{
		"testdata": "/mnt",
	}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("run_test", []byte{})

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := "hello world!"

			assert.Equal(t, expected, actual)
		}
	}
}

func TestReadOnlyMount(t *testing.T) {
	manifest := manifest("read_write.wasm")
	manifest.AllowedPaths = map[string]string{
		"ro:testdata": "/mnt",
	}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())
		plugin.Config["path"] = "/mnt/test.txt"

		exit, output, err := plugin.Call("try_read", []byte{})

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := "hello world!"

			assert.Equal(t, expected, actual)
		}

		_, _, err = plugin.Call("try_write", []byte("hello hello!"))

		assert.NotNil(t, err, "Write must fail")
		assert.Contains(t, err.Error(), "Failed to write file")
	}
}

func TestCountVowels(t *testing.T) {
	manifest := manifest("count_vowels.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("count_vowels", []byte("hello world"))

		if assertCall(t, err, exit) {
			expected := 3 // 3 vowels

			var actual map[string]int
			json.Unmarshal(output, &actual)

			assert.Equal(t, expected, actual["count"])
		}
	}
}

func TestCountVowelsStdGo(t *testing.T) {
	manifest := manifest("std_command.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("_start", []byte("ben"))

		result := string(output)
		if assertCall(t, err, exit) {
			expected := "hello ben"

			assert.Equal(t, expected, result)
		}
	}
}

func TestMultipleCallsOutput(t *testing.T) {
	manifest := manifest("count_vowels.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output1, err := plugin.Call("count_vowels", []byte("aaa"))

		if !assertCall(t, err, exit) {
			return
		}

		exit, output2, err := plugin.Call("count_vowels", []byte("bbba"))

		if !assertCall(t, err, exit) {
			return
		}

		assert.Equal(t, `{"count":3,"total":3,"vowels":"aeiouAEIOU"}`, string(output1))
		assert.Equal(t, `{"count":1,"total":4,"vowels":"aeiouAEIOU"}`, string(output2))
	}
}

func TestHelloHaskell(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer func() {
		log.SetOutput(os.Stderr)
	}()

	manifest := manifest("hello_haskell.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		SetLogLevel(LogLevelTrace)
		plugin.Config["greeting"] = "Howdy"

		exit, output, err := plugin.Call("testing", []byte("John"))

		if assertCall(t, err, exit) {
			actual := string(output)
			expected := "Howdy, John"

			assert.Equal(t, expected, actual)

			logs := buf.String()

			assert.Contains(t, logs, "Initialized Haskell language runtime.")
		}
	}
}

func TestJsonManifest(t *testing.T) {
	m := `
	{
		"wasm": [
		  {
			"path": "wasm/sleep.wasm"
		  }
		],
		"memory": {
		  "max_pages": 100
		},
		"config": {
		  "key1": "value1",
		  "key2": "value2",
		  "duration": "3"
		},
		"timeout_ms": 100
	}
	`

	manifest := Manifest{}
	err := manifest.UnmarshalJSON([]byte(m))
	if err != nil {
		t.Error(err)
	}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, _, err := plugin.Call("run_test", []byte{})

		assert.Equal(t, sys.ExitCodeDeadlineExceeded, exit, "Exit code must be `sys.ExitCodeDeadlineExceeded`")
		assert.Equal(t, "module closed with context deadline exceeded", err.Error())
	}
}

func TestInputOffset(t *testing.T) {
	manifest := manifest("input_offset.wasm")

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		input_data := []byte("hello world")
		exit, output, err := plugin.Call("input_offset_length", input_data)

		if assertCall(t, err, exit) {
			assert.Equal(t, len(input_data), int(output[0]))
		}
	}
}

func TestObserve(t *testing.T) {
	ctx := context.Background()

	var buf bytes.Buffer
	log.SetOutput(&buf)

	adapter := stdout.NewStdoutAdapter()
	adapter.Start(ctx)

	manifest := manifest("nested.c.instr.wasm")

	config := PluginConfig{
		EnableWasi:     true,
		ObserveAdapter: adapter.AdapterBase,
		ObserveOptions: &observe.Options{
			SpanFilter:        &observe.SpanFilter{MinDuration: 1 * time.Nanosecond},
			ChannelBufferSize: 1024,
		},
	}

	// Plugin 1
	plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
	if err != nil {
		panic(err)
	}

	instance, err := plugin.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})
	if err != nil {
		panic(err)
	}

	meta := map[string]string{
		"http.url":         "https://example.com/my-endpoint",
		"http.status_code": "200",
		"http.client_ip":   "192.168.1.0",
	}

	instance.traceCtx.Metadata(meta)

	_, _, _ = instance.Call("_start", []byte("hello world"))
	plugin.Close(ctx)

	// HACK: make sure we give enough time for the events to get flushed
	time.Sleep(100 * time.Millisecond)

	actual := buf.String()
	assert.Contains(t, actual, "  Call to _start took")
	assert.Contains(t, actual, "      Call to main took")
	assert.Contains(t, actual, "        Call to one took")
	assert.Contains(t, actual, "          Call to two took")
	assert.Contains(t, actual, "            Call to three took")
	assert.Contains(t, actual, "              Call to printf took")

	// Reset underlying buffer
	buf.Reset()

	// Plugin 2
	plugin2, err := NewCompiledPlugin(ctx, manifest, config, nil)
	if err != nil {
		panic(err)
	}

	instance2, err := plugin2.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})
	if err != nil {
		panic(err)
	}

	_, _, _ = instance2.Call("_start", []byte("hello world"))
	plugin2.Close(ctx)

	// HACK: make sure we give enough time for the events to get flushed
	time.Sleep(100 * time.Millisecond)

	actual2 := buf.String()
	assert.Contains(t, actual2, "  Call to _start took")
	assert.Contains(t, actual2, "      Call to main took")
	assert.Contains(t, actual2, "        Call to one took")
	assert.Contains(t, actual2, "          Call to two took")
	assert.Contains(t, actual2, "            Call to three took")
	assert.Contains(t, actual2, "              Call to printf took")
}

// make sure cancelling the context given to NewCompiledPlugin doesn't affect plugin calls
func TestContextCancel(t *testing.T) {
	manifest := manifest("sleep.wasm")
	manifest.Config["duration"] = "0" // sleep for 0 seconds

	ctx, cancel := context.WithCancel(context.Background())
	config := PluginConfig{
		EnableWasi:    true,
		RuntimeConfig: wazero.NewRuntimeConfig().WithCloseOnContextDone(true),
	}

	plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
	if err != nil {
		t.Errorf("Could not create plugin: %v", err)
	}

	instance, err := plugin.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})

	defer plugin.Close(context.Background())
	cancel() // cancel the parent context

	exit, out, err := instance.CallWithContext(context.Background(), "run_test", []byte{})

	if assertCall(t, err, exit) {
		assert.Equal(t, "slept for 0 seconds", string(out))
	}
}

// make sure we can still turn on experimental wazero features
func TestEnableExperimentalFeature(t *testing.T) {
	var buf bytes.Buffer

	// Set context to one that has an experimental listener
	ctx := experimental.WithFunctionListenerFactory(context.Background(), logging.NewHostLoggingListenerFactory(&buf, logging.LogScopeAll))

	manifest := manifest("sleep.wasm")
	manifest.Config["duration"] = "0" // sleep for 0 seconds

	config := PluginConfig{
		EnableWasi:    true,
		RuntimeConfig: wazero.NewRuntimeConfig().WithCloseOnContextDone(true),
	}

	plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
	if err != nil {
		t.Errorf("Could not create plugin: %v", err)
	}
	defer plugin.Close(context.Background())

	instance, err := plugin.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime(),
	})
	defer instance.Close(ctx)

	var buf2 bytes.Buffer
	ctx = experimental.WithFunctionListenerFactory(context.Background(), logging.NewHostLoggingListenerFactory(&buf2, logging.LogScopeAll))
	exit, out, err := instance.CallWithContext(ctx, "run_test", []byte{})

	if assertCall(t, err, exit) {
		assert.Equal(t, "slept for 0 seconds", string(out))

		assert.NotEmpty(t, buf.String())
		assert.Empty(t, buf2.String())
	}
}

func TestModuleLinking(t *testing.T) {
	manifest := Manifest{
		Wasm: []Wasm{
			WasmFile{
				Path: "wasm/lib.wasm",
				Name: "lib",
			},
			WasmFile{
				Path: "wasm/main.wasm",
				Name: "main",
			},
		},
	}

	if plugin, ok := pluginInstance(t, manifest); ok {
		defer plugin.Close(context.Background())

		exit, output, err := plugin.Call("run_test", []byte("benjamin"))

		if assertCall(t, err, exit) {
			expected := "Hello, BENJAMIN"

			actual := string(output)

			assert.Equal(t, expected, actual)
		}
	}
}

func TestModuleLinkingMultipleInstances(t *testing.T) {
	manifest := Manifest{
		Wasm: []Wasm{
			WasmFile{
				Path: "wasm/lib.wasm",
				Name: "lib",
			},
			WasmFile{
				Path: "wasm/main.wasm",
				Name: "main",
			},
		},
	}

	ctx := context.Background()
	config := wasiPluginConfig()

	compiledPlugin, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi: true,
	}, []HostFunction{})

	if err != nil {
		t.Fatalf("Could not create plugin: %v", err)
	}

	for i := 0; i < 3; i++ {
		plugin, err := compiledPlugin.Instance(ctx, config)
		if err != nil {
			t.Fatalf("Could not create plugin instance: %v", err)
		}
		// purposefully not closing the plugin instance

		for j := 0; j < 3; j++ {

			exit, output, err := plugin.Call("run_test", []byte("benjamin"))

			if assertCall(t, err, exit) {
				expected := "Hello, BENJAMIN"

				actual := string(output)

				assert.Equal(t, expected, actual)
			}
		}
	}
}

func TestCompiledModuleMultipleInstances(t *testing.T) {
	manifest := Manifest{
		Wasm: []Wasm{
			WasmFile{
				Path: "wasm/count_vowels.wasm",
				Name: "main",
			},
		},
	}

	ctx := context.Background()
	config := wasiPluginConfig()

	compiledPlugin, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi: true,
	}, []HostFunction{})

	if err != nil {
		t.Fatalf("Could not create plugin: %v", err)
	}

	var wg sync.WaitGroup
	numInstances := 300

	// Create and test instances in parallel
	for i := 0; i < numInstances; i++ {
		wg.Add(1)
		go func(instanceNum int) {
			defer wg.Done()

			plugin, err := compiledPlugin.Instance(ctx, config)
			if err != nil {
				t.Errorf("Could not create plugin instance %d: %v", instanceNum, err)
				return
			}
			// purposefully not closing the plugin instance

			// Sequential calls for this instance
			for j := 0; j < 3; j++ {
				exit, _, err := plugin.Call("count_vowels", []byte("benjamin"))
				if err != nil {
					t.Errorf("Instance %d, call %d failed: %v", instanceNum, j, err)
					return
				}
				if exit != 0 {
					t.Errorf("Instance %d, call %d returned non-zero exit code: %d", instanceNum, j, exit)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestMultipleCallsOutputParallel(t *testing.T) {
	manifest := manifest("count_vowels.wasm")
	numInstances := 300

	var wg sync.WaitGroup

	// Create and test instances in parallel
	for i := 0; i < numInstances; i++ {
		wg.Add(1)
		go func(instanceNum int) {
			defer wg.Done()

			if plugin, ok := pluginInstance(t, manifest); ok {
				defer plugin.Close(context.Background())

				// Sequential calls for this instance
				exit, output1, err := plugin.Call("count_vowels", []byte("aaa"))
				if !assertCall(t, err, exit) {
					return
				}

				exit, output2, err := plugin.Call("count_vowels", []byte("bbba"))
				if !assertCall(t, err, exit) {
					return
				}

				assert.Equal(t, `{"count":3,"total":3,"vowels":"aeiouAEIOU"}`, string(output1))
				assert.Equal(t, `{"count":1,"total":4,"vowels":"aeiouAEIOU"}`, string(output2))
			}
		}(i)
	}

	wg.Wait()
}

func BenchmarkInitialize(b *testing.B) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	defer cache.Close(ctx)

	b.ResetTimer()
	b.Run("noop", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			manifest := Manifest{Wasm: []Wasm{WasmFile{Path: "wasm/noop.wasm"}}}

			config := PluginConfig{
				EnableWasi:    true,
				RuntimeConfig: wazero.NewRuntimeConfig(),
			}

			plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
			if err != nil {
				panic(err)
			}

			_, err = plugin.Instance(ctx, PluginInstanceConfig{
				ModuleConfig: wazero.NewModuleConfig(),
			})
			if err != nil {
				panic(err)
			}
		}
	})
}

func BenchmarkInitializeWithCache(b *testing.B) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	defer cache.Close(ctx)

	b.ResetTimer()
	b.Run("noop", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			manifest := Manifest{Wasm: []Wasm{WasmFile{Path: "wasm/noop.wasm"}}}

			config := PluginConfig{
				EnableWasi:    true,
				RuntimeConfig: wazero.NewRuntimeConfig().WithCompilationCache(cache),
			}

			plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
			if err != nil {
				panic(err)
			}

			_, err = plugin.Instance(ctx, PluginInstanceConfig{
				ModuleConfig: wazero.NewModuleConfig(),
			})
			if err != nil {
				panic(err)
			}
		}
	})
}

func BenchmarkNoop(b *testing.B) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	defer cache.Close(ctx)

	manifest := Manifest{Wasm: []Wasm{WasmFile{Path: "wasm/noop.wasm"}}}

	config := PluginConfig{
		EnableWasi:    true,
		RuntimeConfig: wazero.NewRuntimeConfig().WithCompilationCache(cache),
	}

	plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
	if err != nil {
		panic(err)
	}
	defer plugin.Close(ctx)

	instance, err := plugin.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig(),
	})
	if err != nil {
		panic(err)
	}

	b.ResetTimer()

	b.Run("noop", func(b *testing.B) {
		b.ReportAllocs()

		for i := 0; i < b.N; i++ {
			_, _, err := instance.Call("run_test", []byte{})
			if err != nil {
				panic(err)
			}
		}
	})
}

var (
	Regex2048 = "BYwnOjWhprPmDncp8qpQ5CY4r1RGZuqKLBowmtMCd test ETjLOG685YC4RIjXB0HadNpqYS4M7GPGUVAKRZRC1ibqQqGnuzqX2Hjosm6MKNCp5QifX7Up2phqkFqkjpSu3k59oi6M5YbTMiy4JukVFx2402IlrHU1McK7US0skB1cF0W2ZDpsypNmGJRXRMY0pPsYbw7G2a0xJnhTITXcuF5xJWR1rz5zdGZQbbjZoHZcEnveDFq5kOmCVc test DsJVHTsAlypLI9sVtbTLwmE1DG2C6AgUo3GO1DpCx3jV43oXUxaTVJqZO13AYqvNPbxizYZ5BckZFBbJybY3Vnm20Sm7nXbwZs5N2ugz3EpUQvXwqHdHWzc1T8uKPD5LTDM8UBpVoF test 9G3mWarrp43SvoidITriFhzHmyVWNd6n2LIVocr3pOai4DOlkAn7QDup6z6spMAf8UcI4wbfoSzG0k5Qy1rGBhPaJKJRW2 MC9ma3U3rnjAOBtEUHZ2qfOUpfMNgPlGpvzr4IGNNFf9RFlF7yRUBvRnYxyonIWPPiR1x1wWgxc20o5cW4GU7kytAOuGlpzpykcAxCJLLP6wJegaMhAeb8xBLpuBetNEbfcyyOcJBun5BhmFOmv8 test IvICWx2wlYZ61YDBpPcIpqnMb9MHwT8GroC1YITZBlNGBHMpAe4d2sNZe9d0Wvfbv5mMo30Bm1Pa5S3x38jgu6y0BaqZl9GhlukE9CqPJGUsJZ5suDH19WiOrvz7mXwXhi4lWm1YdwNi0xhVnXITtmKq5rikIS6dul1USgDf3TwyLYpyCG46Xj92PssJmnhPdH1WAnvXY sbs8RaemyqmPggtGNwU2JjuPjdmQRakIusv2WimN7zG8R8Pf1225IAJ2j8aiZBrxnjmrucaYOQCrLm7e2Q5q8 test HOkCEJJGHVLYJtGgHKa1PRQ5qCcsIAUdkW3yRfdulutteLe3We9z9XQvWuTYMLDPpOJqMzDNTGpTYts7AL8pFog1k82XVuMZ6ItccxOBpuzDcahH4wDqCGjak8qPVxmnrGmSsrdUHVz6SrScElMo0nOF8RIpYAVdJr5NxWIK1uzc1iIiZnbUD6uDNmBkmfec6IgK6aqnEZaGLDJXDHSYfzWUOi7y3KNPl0CghL9BId8v4040mCKMfmdthWWLJ2tpWIo1482ghiU5 2qtrzgFgYKfyfr4X6FXzN3hM3bLnuwItQrTCEp3BYz79bCAaQGhicZzqE83Mh2 test IIVID622qlEyVEGuEmNJ5JteEzbpklhTKnVMflzzWyWbZe6kIgeUr9mxWjkJGisvRbZKwfnojeC82M1nHgUa4k46x7Dw7mL3rChORjBxBMYjFeOvCsT6kEo3vPeachLUKdkExJbr9Yei0fKyOFSDlxpFhlRKuwGxXu4jGo4CzKDsVsahqzC9iGw53bHiw0V4Pwmdhzv482s3zU9XLTgQr6GuL1I0kSfh9BkVoK5fFvg1hm7ECrt6p8q3kLVjxte EK9W9q2q9etMaPLymcCRZ0XauMDzJY08JeVvovnT2g5hxE7UGW1 test YRotQUivrrXQnhEw55faznZZBU1ULVs4BfYkIkEfS91NetBhona6zrzDwMsXi0FJjdaiJ25lvetPDaMzUs0l6nfkGkVyU376mFPfPkpBKZR2z2Xwzxndi0SkUnqm8jCa7iq2oSJstTdUXtCK2xTXMIh7tiuPVftit GFYQXXI3vY QFe1xShWJgFAqYguQ8gcxMPSzMlyDaPmMuTPgFZDM0cd test NS3fTggxBa4p5jgS4S0nhae05RkYkXGzuNMXeu6IoR9PFqVFnXcBYD0Ld9otrAiqUuIGYGmAjm3Wx29va2UtIFaRhL02ckRfycz3BGfwqYl3TGtjWdKjmxn1WreRIIq5gkbWJws5VQsov0V2U8pGedj N2RDqWgh2tFiJA9fmytgRgqSnqxIwyBMgY5RnE6CZ0 test Iv4QPiWMu0oG70e4nSNtG13O test "
	Match2048 = "BYwnOjWhprPmDncp8qpQ5CY4r1RGZuqKLBowmtMCd wasm ETjLOG685YC4RIjXB0HadNpqYS4M7GPGUVAKRZRC1ibqQqGnuzqX2Hjosm6MKNCp5QifX7Up2phqkFqkjpSu3k59oi6M5YbTMiy4JukVFx2402IlrHU1McK7US0skB1cF0W2ZDpsypNmGJRXRMY0pPsYbw7G2a0xJnhTITXcuF5xJWR1rz5zdGZQbbjZoHZcEnveDFq5kOmCVc wasm DsJVHTsAlypLI9sVtbTLwmE1DG2C6AgUo3GO1DpCx3jV43oXUxaTVJqZO13AYqvNPbxizYZ5BckZFBbJybY3Vnm20Sm7nXbwZs5N2ugz3EpUQvXwqHdHWzc1T8uKPD5LTDM8UBpVoF wasm 9G3mWarrp43SvoidITriFhzHmyVWNd6n2LIVocr3pOai4DOlkAn7QDup6z6spMAf8UcI4wbfoSzG0k5Qy1rGBhPaJKJRW2 MC9ma3U3rnjAOBtEUHZ2qfOUpfMNgPlGpvzr4IGNNFf9RFlF7yRUBvRnYxyonIWPPiR1x1wWgxc20o5cW4GU7kytAOuGlpzpykcAxCJLLP6wJegaMhAeb8xBLpuBetNEbfcyyOcJBun5BhmFOmv8 wasm IvICWx2wlYZ61YDBpPcIpqnMb9MHwT8GroC1YITZBlNGBHMpAe4d2sNZe9d0Wvfbv5mMo30Bm1Pa5S3x38jgu6y0BaqZl9GhlukE9CqPJGUsJZ5suDH19WiOrvz7mXwXhi4lWm1YdwNi0xhVnXITtmKq5rikIS6dul1USgDf3TwyLYpyCG46Xj92PssJmnhPdH1WAnvXY sbs8RaemyqmPggtGNwU2JjuPjdmQRakIusv2WimN7zG8R8Pf1225IAJ2j8aiZBrxnjmrucaYOQCrLm7e2Q5q8 wasm HOkCEJJGHVLYJtGgHKa1PRQ5qCcsIAUdkW3yRfdulutteLe3We9z9XQvWuTYMLDPpOJqMzDNTGpTYts7AL8pFog1k82XVuMZ6ItccxOBpuzDcahH4wDqCGjak8qPVxmnrGmSsrdUHVz6SrScElMo0nOF8RIpYAVdJr5NxWIK1uzc1iIiZnbUD6uDNmBkmfec6IgK6aqnEZaGLDJXDHSYfzWUOi7y3KNPl0CghL9BId8v4040mCKMfmdthWWLJ2tpWIo1482ghiU5 2qtrzgFgYKfyfr4X6FXzN3hM3bLnuwItQrTCEp3BYz79bCAaQGhicZzqE83Mh2 wasm IIVID622qlEyVEGuEmNJ5JteEzbpklhTKnVMflzzWyWbZe6kIgeUr9mxWjkJGisvRbZKwfnojeC82M1nHgUa4k46x7Dw7mL3rChORjBxBMYjFeOvCsT6kEo3vPeachLUKdkExJbr9Yei0fKyOFSDlxpFhlRKuwGxXu4jGo4CzKDsVsahqzC9iGw53bHiw0V4Pwmdhzv482s3zU9XLTgQr6GuL1I0kSfh9BkVoK5fFvg1hm7ECrt6p8q3kLVjxte EK9W9q2q9etMaPLymcCRZ0XauMDzJY08JeVvovnT2g5hxE7UGW1 wasm YRotQUivrrXQnhEw55faznZZBU1ULVs4BfYkIkEfS91NetBhona6zrzDwMsXi0FJjdaiJ25lvetPDaMzUs0l6nfkGkVyU376mFPfPkpBKZR2z2Xwzxndi0SkUnqm8jCa7iq2oSJstTdUXtCK2xTXMIh7tiuPVftit GFYQXXI3vY QFe1xShWJgFAqYguQ8gcxMPSzMlyDaPmMuTPgFZDM0cd wasm NS3fTggxBa4p5jgS4S0nhae05RkYkXGzuNMXeu6IoR9PFqVFnXcBYD0Ld9otrAiqUuIGYGmAjm3Wx29va2UtIFaRhL02ckRfycz3BGfwqYl3TGtjWdKjmxn1WreRIIq5gkbWJws5VQsov0V2U8pGedj N2RDqWgh2tFiJA9fmytgRgqSnqxIwyBMgY5RnE6CZ0 wasm Iv4QPiWMu0oG70e4nSNtG13O wasm "

	Regex4096 = Regex2048 + Regex2048
	Match4096 = Match2048 + Match2048

	Regex8192 = Regex4096 + Regex4096
	Match8192 = Match4096 + Match4096

	Regex16384 = Regex8192 + Regex8192
	Match16384 = Match8192 + Match8192

	Regex32768 = Regex16384 + Regex16384
	Match32768 = Match16384 + Match16384

	Regex65536 = Regex32768 + Regex32768
	Match65536 = Match32768 + Match32768
)

func BenchmarkReplace(b *testing.B) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	defer cache.Close(ctx)

	manifest := Manifest{Wasm: []Wasm{WasmFile{Path: "wasm/replace.wasm"}}}

	config := PluginConfig{
		EnableWasi:    true,
		RuntimeConfig: wazero.NewRuntimeConfig().WithCompilationCache(cache),
	}

	plugin, err := NewCompiledPlugin(ctx, manifest, config, nil)
	if err != nil {
		panic(err)
	}
	defer plugin.Close(ctx)

	instance, err := plugin.Instance(ctx, PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig(),
	})

	b.ResetTimer()

	inputs := map[string][]byte{
		"empty": {},
		"2048":  []byte(Regex2048),
		"4096":  []byte(Regex4096),
		"8192":  []byte(Regex8192),
		"16383": []byte(Regex16384),
		"32768": []byte(Regex32768),
	}

	expected := map[string][]byte{
		"empty": {},
		"2048":  []byte(Match2048),
		"4096":  []byte(Match4096),
		"8192":  []byte(Match8192),
		"16383": []byte(Match16384),
		"32768": []byte(Match32768),
	}

	for k, v := range inputs {
		expected := expected[k]
		b.Run(k, func(b *testing.B) {
			input := v
			b.SetBytes(int64(len(input)))
			b.ReportAllocs()

			for i := 0; i < b.N; i++ {
				_, out, err := instance.Call("run_test", input)
				if err != nil {
					fmt.Println("SOMETHING BAD HAPPENED: ", err)
					panic(err)
				}

				if !equal(out, expected) {
					fmt.Println(string(out))
					panic("invalid regex match")
				}
			}
		})
	}
}

func wasiPluginConfig() PluginInstanceConfig {
	config := PluginInstanceConfig{
		ModuleConfig: wazero.NewModuleConfig().WithSysWalltime().WithStdout(os.Stdout).WithStderr(os.Stderr),
	}
	return config
}

func manifest(name string) Manifest {
	manifest := Manifest{
		Wasm: []Wasm{
			WasmFile{
				Path: fmt.Sprintf("wasm/%v", name),
				Hash: "",
				Name: "main",
			},
		},
		Config:       make(map[string]string),
		AllowedHosts: []string{},
		AllowedPaths: make(map[string]string),
	}
	return manifest
}

func pluginInstance(t *testing.T, manifest Manifest, funcs ...HostFunction) (*Plugin, bool) {
	ctx := context.Background()
	config := wasiPluginConfig()

	plugin, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi: true,
	}, funcs)

	if err != nil {
		t.Errorf("Could not create plugin: %v", err)
		return nil, false
	}

	instance, err := plugin.Instance(ctx, config)
	if err != nil {
		t.Errorf("Could not create plugin instance: %v", err)
		return nil, false
	}

	return instance, true
}

func pluginInstanceHttpHeaders(t *testing.T, manifest Manifest, funcs ...HostFunction) (*Plugin, bool) {
	ctx := context.Background()
	config := wasiPluginConfig()

	plugin, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi:                true,
		EnableHttpResponseHeaders: true,
	}, funcs)

	if err != nil {
		t.Errorf("Could not create plugin: %v", err)
		return nil, false
	}

	instance, err := plugin.Instance(ctx, config)
	if err != nil {
		t.Errorf("Could not create plugin instance: %v", err)
		return nil, false
	}

	return instance, true
}

func plugin(t *testing.T, manifest Manifest, funcs ...HostFunction) *CompiledPlugin {
	ctx := context.Background()
	p, err := NewCompiledPlugin(ctx, manifest, PluginConfig{
		EnableWasi:    true,
		RuntimeConfig: wazero.NewRuntimeConfigCompiler(),
	}, funcs)
	require.NoError(t, err)
	return p
}

func assertCall(t *testing.T, err error, exit uint32) bool {
	if err != nil {
		t.Error(err)
		return false
	} else if exit != 0 {
		t.Errorf("Call failed. Exit code: %v", exit)
		return false
	}

	return true
}

func uintToLEBytes(num uint) []byte {
	var bytes [4]byte
	bytes[0] = byte(num)
	bytes[1] = byte(num >> 8)
	bytes[2] = byte(num >> 16)
	bytes[3] = byte(num >> 24)
	return bytes[:]
}

func uintFromLEBytes(bytes []byte) uint {
	return uint(bytes[0]) | uint(bytes[1])<<8 | uint(bytes[2])<<16 | uint(bytes[3])<<24
}

// bytesPerCall reports how much a call allocates once the plugin is warm.
// runtime.MemStats counts the whole process, so anything another goroutine
// allocates meanwhile is counted too. That can only add, so the smallest of a
// few rounds is the closest to the call's own cost.
func bytesPerCall(t *testing.T, call func()) uint64 {
	t.Helper()
	call() // the first call looks the functions up

	const rounds, calls = 5, 100
	least := ^uint64(0)
	for r := 0; r < rounds; r++ {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for i := 0; i < calls; i++ {
			call()
		}
		runtime.ReadMemStats(&after)
		least = min(least, (after.TotalAlloc-before.TotalAlloc)/calls)
	}
	return least
}

// greetHostFunctions are the two host functions host_multiple.wasm imports.
// When calledBack is not empty, the green one first calls that export on
// plugin, so the guest is re-entered while say_green is still running.
func greetHostFunctions(plugin **Plugin, calledBack string, inner *string) []HostFunction {
	nested := false
	message := func(name, prefix string, callBack bool) HostFunction {
		return NewHostFunctionWithStack(name,
			func(ctx context.Context, p *CurrentPlugin, stack []uint64) {
				input, err := p.ReadString(stack[0])
				if err != nil {
					panic(err)
				}

				if callBack && calledBack != "" && !nested {
					nested = true
					_, out, err := (*plugin).CallWithContext(ctx, calledBack, []byte(`{"name":"inner"}`))
					nested = false
					if err != nil {
						panic(err)
					}
					*inner = string(out)
				}

				offset, err := p.WriteString(prefix + input)
				if err != nil {
					panic(err)
				}
				stack[0] = offset
			},
			[]ValueType{ValueTypePTR}, []ValueType{ValueTypePTR})
	}
	return []HostFunction{
		message("hostGreenMessage", "green:", true),
		message("hostPurpleMessage", "purple:", false),
	}
}

// A warm plugin must not look its functions up again on every call. wazero
// builds a new function with its own call stack for each lookup, which used
// to cost a plain call about 80 KB and a call across linked modules 250 KB.
func TestCallKeepsFunctions(t *testing.T) {
	// Well above what a warm call needs (about 1 KB) and far below one
	// function lookup (tens of KB).
	const limit = 16 << 10

	t.Run("export", func(t *testing.T) {
		plugin, ok := pluginInstance(t, manifest("count_vowels.wasm"))
		if !ok {
			return
		}
		defer plugin.Close(context.Background())

		n := bytesPerCall(t, func() {
			_, out, err := plugin.Call("count_vowels", []byte("hello world"))
			require.NoError(t, err)
			require.Contains(t, string(out), `"count":3`)
		})
		t.Logf("%d bytes per call", n)
		assert.Less(t, n, uint64(limit))
	})

	t.Run("linked module", func(t *testing.T) {
		plugin, ok := pluginInstance(t, Manifest{Wasm: []Wasm{
			WasmFile{Path: "wasm/lib.wasm", Name: "lib"},
			WasmFile{Path: "wasm/main.wasm", Name: "main"},
		}})
		if !ok {
			return
		}
		defer plugin.Close(context.Background())

		n := bytesPerCall(t, func() {
			_, out, err := plugin.Call("run_test", []byte("benjamin"))
			require.NoError(t, err)
			require.Equal(t, "Hello, BENJAMIN", string(out))
		})
		t.Logf("%d bytes per call", n)
		assert.Less(t, n, uint64(limit))
	})

	t.Run("host function calls another export", func(t *testing.T) {
		var plugin *Plugin
		var inner string
		plugin, ok := pluginInstance(t, manifest("host_multiple.wasm"), greetHostFunctions(&plugin, "say_purple", &inner)...)
		if !ok {
			return
		}
		defer plugin.Close(context.Background())

		n := bytesPerCall(t, func() {
			_, _, err := plugin.Call("say_green", []byte(`{"name":"outer"}`))
			require.NoError(t, err)
		})
		t.Logf("%d bytes per call", n)
		assert.Less(t, n, uint64(limit))
	})
}

// A host function may call back into the plugin that called it. The export
// that is still running must not be reused for the inner call: wazero would
// run it on the outer call's stack and the outer call would come back with the
// inner call's data. A different export can be reused. Either way both calls
// must return what they return on their own.
func TestHostFunctionCallsBackIntoPlugin(t *testing.T) {
	// The inputs differ in length so that one call's data cannot pass for
	// the other's.
	outerInput := []byte(`{"name":"the outer call, which has a much longer name"}`)
	innerInput := []byte(`{"name":"inner"}`)

	alone := func(t *testing.T, export string, input []byte) string {
		var plugin *Plugin
		var inner string
		plugin, ok := pluginInstance(t, manifest("host_multiple.wasm"), greetHostFunctions(&plugin, "", &inner)...)
		require.True(t, ok)
		defer plugin.Close(context.Background())
		_, out, err := plugin.Call(export, input)
		require.NoError(t, err)
		require.NotEmpty(t, out)
		return string(out)
	}

	for _, calledBack := range []string{"say_green", "say_purple"} {
		t.Run("into "+calledBack, func(t *testing.T) {
			wantOuter := alone(t, "say_green", outerInput)
			wantInner := alone(t, calledBack, innerInput)

			var plugin *Plugin
			var inner string
			plugin, ok := pluginInstance(t, manifest("host_multiple.wasm"), greetHostFunctions(&plugin, calledBack, &inner)...)
			require.True(t, ok)
			defer plugin.Close(context.Background())

			for i := 0; i < 3; i++ {
				inner = ""
				exit, out, err := plugin.Call("say_green", outerInput)
				require.NoError(t, err)
				require.Equal(t, uint32(0), exit)
				assert.Equal(t, wantOuter, string(out), "outer call %d", i)
				assert.Equal(t, wantInner, inner, "inner call %d", i)
			}
		})
	}
}

// A call that fails must leave the kept functions usable.
func TestCallAfterFailedCall(t *testing.T) {
	t.Run("guest error", func(t *testing.T) {
		plugin, ok := pluginInstance(t, manifest("fail.wasm"))
		require.True(t, ok)
		defer plugin.Close(context.Background())

		for i := 0; i < 3; i++ {
			exit, _, err := plugin.Call("run_test", []byte{})
			assert.Equal(t, uint32(1), exit)
			assert.EqualError(t, err, "Some error message")
		}
	})

	t.Run("unknown function", func(t *testing.T) {
		plugin, ok := pluginInstance(t, manifest("count_vowels.wasm"))
		require.True(t, ok)
		defer plugin.Close(context.Background())

		for i := 0; i < 3; i++ {
			_, _, err := plugin.Call("missing", []byte("hello world"))
			assert.EqualError(t, err, "unknown function: missing")
			assert.False(t, plugin.FunctionExists("missing"))

			assert.True(t, plugin.FunctionExists("count_vowels"))
			_, out, err := plugin.Call("count_vowels", []byte("hello world"))
			require.NoError(t, err)
			assert.Contains(t, string(out), `"count":3`)
		}
	})

	t.Run("host function panic", func(t *testing.T) {
		fail := true
		mult := NewHostFunctionWithStack("mult",
			func(ctx context.Context, p *CurrentPlugin, stack []uint64) {
				if fail {
					panic("host function failed")
				}
				stack[0] = EncodeI32(DecodeI32(stack[0]) * DecodeI32(stack[1]))
			},
			[]ValueType{ValueTypePTR, ValueTypePTR}, []ValueType{ValueTypePTR})

		plugin, ok := pluginInstance(t, manifest("host.wasm"), mult)
		require.True(t, ok)
		defer plugin.Close(context.Background())

		_, _, err := plugin.Call("run_test", []byte{})
		require.ErrorContains(t, err, "host function failed")

		fail = false
		exit, out, err := plugin.Call("run_test", []byte{})
		require.NoError(t, err)
		assert.Equal(t, uint32(0), exit)
		assert.Equal(t, "42 x 2 = 84", string(out))
	})

	t.Run("closed", func(t *testing.T) {
		plugin, ok := pluginInstance(t, manifest("count_vowels.wasm"))
		require.True(t, ok)

		_, _, err := plugin.Call("count_vowels", []byte("hello world"))
		require.NoError(t, err)
		require.NoError(t, plugin.Close(context.Background()))

		_, _, err = plugin.Call("count_vowels", []byte("hello world"))
		assert.EqualError(t, err, "module is closed")
	})
}

// Instances of one compiled plugin keep their own functions, so each can be
// used from its own goroutine.
func TestInstancesInGoroutines(t *testing.T) {
	ctx := context.Background()
	compiled, err := NewCompiledPlugin(ctx, manifest("count_vowels.wasm"), PluginConfig{EnableWasi: true}, nil)
	require.NoError(t, err)
	defer compiled.Close(ctx)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			plugin, err := compiled.Instance(ctx, wasiPluginConfig())
			if err != nil {
				errs <- err
				return
			}
			defer plugin.Close(ctx)

			for i := 0; i < 200; i++ {
				_, out, err := plugin.Call("count_vowels", []byte("hello world"))
				if err != nil {
					errs <- err
					return
				}
				if !strings.Contains(string(out), `"count":3`) {
					errs <- fmt.Errorf("unexpected output %q", out)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
