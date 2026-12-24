import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import WebcamQrScanner, { PREFERRED_CAMERA_STORAGE_KEY } from './WebcamQrScanner';

function createMockStream(deviceId: string) {
  const stop = vi.fn();
  const track = {
    stop,
    getSettings: () => ({ deviceId }),
  };
  return {
    stream: {
      getTracks: () => [track],
      getVideoTracks: () => [track],
    } as unknown as MediaStream,
    stop,
  };
}

describe('WebcamQrScanner', () => {
  const originalMediaDevices = navigator.mediaDevices;
  let getUserMediaMock: ReturnType<typeof vi.fn>;
  let enumerateDevicesMock: ReturnType<typeof vi.fn>;
  let addEventListenerMock: ReturnType<typeof vi.fn>;
  let removeEventListenerMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    const store: Record<string, string> = {};
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      writable: true,
      value: {
        getItem: vi.fn((key: string) => store[key] ?? null),
        setItem: vi.fn((key: string, value: string) => {
          store[key] = String(value);
        }),
        removeItem: vi.fn((key: string) => {
          delete store[key];
        }),
        clear: vi.fn(() => {
          for (const k of Object.keys(store)) delete store[k];
        }),
        length: 0,
        key: vi.fn((idx: number) => Object.keys(store)[idx] ?? null),
      },
    });

    vi.spyOn(HTMLMediaElement.prototype, 'play').mockResolvedValue(undefined);

    getUserMediaMock = vi.fn();
    enumerateDevicesMock = vi.fn().mockResolvedValue([
      { kind: 'audioinput', deviceId: 'mic-1', label: 'Mic' },
      { kind: 'videoinput', deviceId: 'cam-1', label: 'OBS Virtual Camera' },
      { kind: 'videoinput', deviceId: 'cam-2', label: 'Logitech Brio' },
      { kind: 'videoinput', deviceId: 'cam-3', label: '' },
    ]);
    addEventListenerMock = vi.fn();
    removeEventListenerMock = vi.fn();

    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: {
        getUserMedia: getUserMediaMock,
        enumerateDevices: enumerateDevicesMock,
        addEventListener: addEventListenerMock,
        removeEventListener: removeEventListenerMock,
      },
    });
  });

  afterEach(() => {
    Object.defineProperty(navigator, 'mediaDevices', {
      configurable: true,
      value: originalMediaDevices,
    });
    vi.restoreAllMocks();
  });

  it('enumerates videoinput cameras after getUserMedia succeeds with fallback labels and active selection', async () => {
    const mock1 = createMockStream('cam-1');
    getUserMediaMock.mockResolvedValueOnce(mock1.stream);

    render(<WebcamQrScanner active onDecode={vi.fn()} />);

    const select = await screen.findByLabelText('Camera');
    expect(select).toHaveTextContent('OBS Virtual Camera');

    fireEvent.mouseDown(select);
    expect(await screen.findByRole('option', { name: 'OBS Virtual Camera' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Logitech Brio' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Camera 3' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Mic' })).not.toBeInTheDocument();
  });

  it('stops previous tracks, restarts with exact deviceId, and saves preference when switching cameras', async () => {
    const mock1 = createMockStream('cam-1');
    const mock2 = createMockStream('cam-2');
    getUserMediaMock.mockResolvedValueOnce(mock1.stream).mockResolvedValueOnce(mock2.stream);

    render(<WebcamQrScanner active onDecode={vi.fn()} />);

    const select = await screen.findByLabelText('Camera');
    fireEvent.mouseDown(select);
    const option = await screen.findByRole('option', { name: 'Logitech Brio' });
    fireEvent.click(option);

    await waitFor(() => {
      expect(mock1.stop).toHaveBeenCalledTimes(1);
      expect(getUserMediaMock).toHaveBeenLastCalledWith({
        video: { deviceId: { exact: 'cam-2' } },
      });
    });

    expect(window.localStorage.getItem(PREFERRED_CAMERA_STORAGE_KEY)).toBe('cam-2');
    expect(await screen.findByLabelText('Camera')).toHaveTextContent('Logitech Brio');
  });

  it('requests saved deviceId immediately on mount when present in localStorage', async () => {
    window.localStorage.setItem(PREFERRED_CAMERA_STORAGE_KEY, 'cam-2');
    const mock2 = createMockStream('cam-2');
    getUserMediaMock.mockResolvedValueOnce(mock2.stream);

    render(<WebcamQrScanner active onDecode={vi.fn()} />);

    await waitFor(() => {
      expect(getUserMediaMock).toHaveBeenCalledWith({
        video: { deviceId: { exact: 'cam-2' } },
      });
    });
  });

  it('falls back to environment camera and clears localStorage when saved camera is missing', async () => {
    window.localStorage.setItem(PREFERRED_CAMERA_STORAGE_KEY, 'cam-missing');
    const missingErr = Object.assign(new Error('Device not found'), { name: 'NotFoundError' });
    const fallbackMock = createMockStream('cam-1');
    getUserMediaMock.mockRejectedValueOnce(missingErr).mockResolvedValueOnce(fallbackMock.stream);

    render(<WebcamQrScanner active onDecode={vi.fn()} />);

    await waitFor(() => {
      expect(getUserMediaMock).toHaveBeenNthCalledWith(1, {
        video: { deviceId: { exact: 'cam-missing' } },
      });
      expect(getUserMediaMock).toHaveBeenNthCalledWith(2, {
        video: { facingMode: 'environment' },
      });
    });

    expect(window.localStorage.getItem(PREFERRED_CAMERA_STORAGE_KEY)).toBeNull();
  });

  it('shows error and still enumerates cameras when getUserMedia fails so user can switch', async () => {
    getUserMediaMock.mockRejectedValueOnce(
      Object.assign(new Error('Could not start video source'), { name: 'NotReadableError' })
    );

    render(<WebcamQrScanner active onDecode={vi.fn()} />);

    expect(await screen.findByText('Could not start video source')).toBeInTheDocument();
    expect(enumerateDevicesMock).toHaveBeenCalled();
    expect(await screen.findByLabelText('Camera')).toBeInTheDocument();
  });

  it('stops active tracks when active becomes false or on unmount', async () => {
    const mock1 = createMockStream('cam-1');
    getUserMediaMock.mockResolvedValueOnce(mock1.stream);

    const { rerender, unmount } = render(<WebcamQrScanner active onDecode={vi.fn()} />);
    await waitFor(() => {
      expect(getUserMediaMock).toHaveBeenCalledTimes(1);
    });

    rerender(<WebcamQrScanner active={false} onDecode={vi.fn()} />);
    expect(mock1.stop).toHaveBeenCalledTimes(1);

    const mock2 = createMockStream('cam-2');
    getUserMediaMock.mockResolvedValueOnce(mock2.stream);
    rerender(<WebcamQrScanner active onDecode={vi.fn()} />);
    await waitFor(() => {
      expect(getUserMediaMock).toHaveBeenCalledTimes(2);
    });

    unmount();
    expect(mock2.stop).toHaveBeenCalledTimes(1);
  });
});
