package buf_test

import (
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/testing/mocks"
	"github.com/golang/mock/gomock"
)

func TestReadError(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockReader := mocks.NewReader(mockCtl)
	mockReader.EXPECT().Read(gomock.Any()).Return(0, errors.New("error"))

	err := buf.Copy(buf.NewReader(mockReader), buf.Discard)
	if err == nil {
		t.Fatal("expected error, but nil")
	}

	if !buf.IsReadError(err) {
		t.Error("expected to be ReadError, but not")
	}

	if err.Error() != "common/buf_test: error" {
		t.Fatal("unexpected error message: ", err.Error())
	}
}

func TestWriteError(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	mockWriter := mocks.NewWriter(mockCtl)
	mockWriter.EXPECT().Write(gomock.Any()).Return(0, errors.New("error"))

	err := buf.Copy(buf.NewReader(rand.Reader), buf.NewWriter(mockWriter))
	if err == nil {
		t.Fatal("expected error, but nil")
	}

	if !buf.IsWriteError(err) {
		t.Error("expected to be WriteError, but not")
	}

	if err.Error() != "common/buf_test: error" {
		t.Fatal("unexpected error message: ", err.Error())
	}
}

func TestCopyOnceTimeoutDataWithError(t *testing.T) {
	broken := errors.New("broken")
	for _, c := range []struct {
		err, want error
		copied    string
	}{{io.EOF, nil, "hello"}, {broken, broken, ""}} {
		reader := &buf.TimeoutWrapperReader{Reader: buf.NewReader(iotest.DataErrReader(io.MultiReader(strings.NewReader("hello"), iotest.ErrReader(c.err))))}
		var got buf.MultiBufferContainer
		if err := buf.CopyOnceTimeout(reader, &got, 5*time.Second); err != c.want {
			t.Errorf("data with %v: got error %v, want %v", c.err, err, c.want)
		}
		if s := got.MultiBuffer.String(); s != c.copied {
			t.Errorf("data with %v: copied %q, want %q", c.err, s, c.copied)
		}
		// the end is still reported by the next read
		if err := buf.CopyOnceTimeout(reader, &got, 5*time.Second); err != c.err {
			t.Errorf("after the data: got error %v, want %v", err, c.err)
		}
	}
}

type TestReader struct{}

func (TestReader) Read(b []byte) (int, error) {
	return len(b), nil
}

func BenchmarkCopy(b *testing.B) {
	reader := buf.NewReader(io.LimitReader(TestReader{}, 10240))
	writer := buf.Discard

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = buf.Copy(reader, writer)
	}
}
