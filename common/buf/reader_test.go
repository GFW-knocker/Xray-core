package buf_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/GFW-knocker/Xray-core/common"
	. "github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/pipe"
)

func TestBytesReaderWriteTo(t *testing.T) {
	pReader, pWriter := pipe.New(pipe.WithSizeLimit(1024))
	reader := &BufferedReader{Reader: pReader}
	b1 := New()
	b1.WriteString("abc")
	b2 := New()
	b2.WriteString("efg")
	common.Must(pWriter.WriteMultiBuffer(MultiBuffer{b1, b2}))
	pWriter.Close()

	pReader2, pWriter2 := pipe.New(pipe.WithSizeLimit(1024))
	writer := NewBufferedWriter(pWriter2)
	writer.SetBuffered(false)

	nBytes, err := io.Copy(writer, reader)
	common.Must(err)
	if nBytes != 6 {
		t.Error("copy: ", nBytes)
	}

	mb, err := pReader2.ReadMultiBuffer()
	common.Must(err)
	if s := mb.String(); s != "abcefg" {
		t.Error("content: ", s)
	}
}

func TestBytesReaderMultiBuffer(t *testing.T) {
	pReader, pWriter := pipe.New(pipe.WithSizeLimit(1024))
	reader := &BufferedReader{Reader: pReader}
	b1 := New()
	b1.WriteString("abc")
	b2 := New()
	b2.WriteString("efg")
	common.Must(pWriter.WriteMultiBuffer(MultiBuffer{b1, b2}))
	pWriter.Close()

	mbReader := NewReader(reader)
	mb, err := mbReader.ReadMultiBuffer()
	common.Must(err)
	if s := mb.String(); s != "abcefg" {
		t.Error("content: ", s)
	}
}

func TestReadByte(t *testing.T) {
	sr := strings.NewReader("abcd")
	reader := &BufferedReader{
		Reader: NewReader(sr),
	}
	b, err := reader.ReadByte()
	common.Must(err)
	if b != 'a' {
		t.Error("unexpected byte: ", b, " want a")
	}
	if reader.BufferedBytes() != 3 { // 3 bytes left in buffer
		t.Error("unexpected buffered Bytes: ", reader.BufferedBytes())
	}

	nBytes, err := reader.WriteTo(DiscardBytes)
	common.Must(err)
	if nBytes != 3 {
		t.Error("unexpect bytes written: ", nBytes)
	}
}

func TestReadBuffer(t *testing.T) {
	{
		sr := strings.NewReader("abcd")
		buf, err := ReadBuffer(sr)
		common.Must(err)

		if s := buf.String(); s != "abcd" {
			t.Error("unexpected str: ", s, " want abcd")
		}
		buf.Release()
	}
}

func TestReadAtMost(t *testing.T) {
	sr := strings.NewReader("abcd")
	reader := &BufferedReader{
		Reader: NewReader(sr),
	}

	mb, err := reader.ReadAtMost(3)
	common.Must(err)
	if s := mb.String(); s != "abc" {
		t.Error("unexpected read result: ", s)
	}

	nBytes, err := reader.WriteTo(DiscardBytes)
	common.Must(err)
	if nBytes != 1 {
		t.Error("unexpect bytes written: ", nBytes)
	}
}

func TestBufferedReaderDataWithError(t *testing.T) {
	const content = "hello world"
	errBroken := errors.New("broken")
	for _, want := range []error{io.EOF, errBroken} {
		newReader := func() *BufferedReader {
			return &BufferedReader{Reader: NewReader(iotest.DataErrReader(io.MultiReader(strings.NewReader(content), iotest.ErrReader(want))))}
		}
		// read reads size bytes at a time and returns the data and the error that ended it.
		read := func(reader io.Reader, size int) (string, error) {
			var got []byte
			for range 100 {
				b := make([]byte, size)
				n, err := reader.Read(b)
				got = append(got, b[:n]...)
				if err != nil {
					return string(got), err
				}
			}
			t.Fatal("no error after 100 reads")
			return "", nil
		}

		for _, size := range []int{1, 4, len(content), 100} {
			if got, err := read(newReader(), size); got != content || err != want {
				t.Errorf("read by %d: got %q, %v, want %q, %v", size, got, err, content, want)
			}
		}

		reader := newReader()
		b := make([]byte, 5)
		common.Must2(io.ReadFull(reader, b))
		mb, err := reader.ReadMultiBuffer()
		if got := string(b) + mb.String(); got != content || err != nil {
			t.Errorf("Read, then ReadMultiBuffer: got %q, %v", got, err)
		}
		if mb, err := reader.ReadMultiBuffer(); !mb.IsEmpty() || err != want {
			t.Errorf("ReadMultiBuffer at the end: got %q, %v, want %v", mb.String(), err, want)
		}

		reader = newReader()
		common.Must2(io.ReadFull(reader, b))
		var rest strings.Builder
		_, err = reader.WriteTo(&rest)
		if want == io.EOF {
			common.Must(err)
		} else if !errors.Is(err, want) {
			t.Errorf("WriteTo: got %v, want %v", err, want)
		}
		if got := string(b) + rest.String(); got != content {
			t.Errorf("Read, then WriteTo: got %q", got)
		}
	}
}

func TestPacketReader_ReadMultiBuffer(t *testing.T) {
	const alpha = "abcefg"
	buf := bytes.NewBufferString(alpha)
	reader := &PacketReader{buf}
	mb, err := reader.ReadMultiBuffer()
	common.Must(err)
	if s := mb.String(); s != alpha {
		t.Error("content: ", s)
	}
}

func TestReaderInterface(t *testing.T) {
	_ = io.Reader(new(ReadVReader))
	_ = Reader(new(ReadVReader))

	_ = Reader(new(BufferedReader))
	_ = io.Reader(new(BufferedReader))
	_ = io.ByteReader(new(BufferedReader))
	_ = io.WriterTo(new(BufferedReader))
}
