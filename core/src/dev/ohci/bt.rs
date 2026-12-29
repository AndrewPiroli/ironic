// Just enough of the BCM2045A for guest BT stacks to init without hanging.  No radio emulation.

use std::collections::VecDeque;
use log::debug;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Pid { Setup, Out, In }

#[derive(Debug)]
pub enum Response {
    /// SETUP/OUT data accepted
    Ack,
    In(Vec<u8>),
    Nak,
    Stall,
}

const EP_EVENT: u8 = 1;
const EP_ACL: u8 = 2;

const DEVICE_DESCRIPTOR: [u8; 18] = [
    18, 1, 0x00, 0x02, 0xe0, 0x01, 0x01, 64,
    0x7e, 0x05, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 1,
];
const CONFIG_DESCRIPTOR: [u8; 39] = [
    9, 2, 39, 0, 1, 1, 0, 0xe0, 50,
    9, 4, 0, 0, 3, 0xe0, 0x01, 0x01, 0,
    7, 5, 0x80 | EP_EVENT, 3, 16, 0, 1,
    7, 5, 0x80 | EP_ACL, 2, 64, 0, 0,
    7, 5, EP_ACL, 2, 64, 0, 0,
];

const BD_ADDR: [u8; 6] = [0x11, 0x02, 0x19, 0x79, 0x00, 0xff];

const EVT_INQUIRY_COMPLETE: u8 = 0x01;
const EVT_COMMAND_COMPLETE: u8 = 0x0e;
const EVT_COMMAND_STATUS: u8 = 0x0f;

#[derive(Default)]
pub struct BluetoothDevice {
    pub address: u8,
    new_address: u8,
    configuration: u8,
    /// bmRequestType and wLength of the control transfer in progress
    request_type: u8,
    request_len: usize,
    control_data: VecDeque<u8>,
    events: VecDeque<Vec<u8>>,
}

impl BluetoothDevice {
    pub fn bus_reset(&mut self) {
        *self = Default::default();
    }

    pub fn transfer(&mut self, endpoint: u8, pid: Pid, data: &[u8]) -> Response {
        match (endpoint, pid) {
            (0, Pid::Setup) => self.setup(data),
            (0, Pid::In) if self.request_type & 0x80 != 0 => {
                let len = data.len().min(self.control_data.len());
                Response::In(self.control_data.drain(..len).collect())
            },
            // Status stage of a host-to-device request
            (0, Pid::In) => {
                self.address = self.new_address;
                Response::In(Vec::new())
            },
            (0, Pid::Out) if self.request_type & 0x80 == 0 => {
                self.control_data.extend(data);
                if self.control_data.len() >= self.request_len {
                    let command: Vec<u8> = self.control_data.drain(..).collect();
                    self.hci_command(&command);
                }
                Response::Ack
            },
            (0, Pid::Out) => Response::Ack,
            (EP_EVENT, Pid::In) => match self.events.pop_front() {
                Some(mut event) => {
                    if event.len() > data.len() {
                        self.events.push_front(event.split_off(data.len()));
                    }
                    Response::In(event)
                },
                None => Response::Nak,
            },
            // No links, so there's never anything to receive, and nowhere to send to
            (EP_ACL, Pid::In) => Response::Nak,
            (EP_ACL, Pid::Out) => Response::Ack,
            _ => Response::Stall,
        }
    }

    fn setup(&mut self, data: &[u8]) -> Response {
        let Ok(setup) = <[u8; 8]>::try_from(data) else {
            return Response::Stall;
        };
        let [request_type, request, value_lo, value_hi, .., len_lo, len_hi] = setup;
        self.request_type = request_type;
        self.request_len = u16::from_le_bytes([len_lo, len_hi]) as usize;
        self.new_address = self.address;
        self.control_data.clear();
        debug!(target: "XHCI", "BT control request {setup:02x?}");

        let reply: &[u8] = match (request_type, request) {
            // HCI command, arrives in the data stage
            (0x20, _) => return Response::Ack,
            (0x80, 6) if value_hi == 1 => &DEVICE_DESCRIPTOR,
            (0x80, 6) if value_hi == 2 => &CONFIG_DESCRIPTOR,
            (0x80..=0x82, 0) => &[0, 0],
            (0x80, 8) => std::slice::from_ref(&self.configuration),
            (0x00, 5) => { self.new_address = value_lo; &[] },
            (0x00, 9) => { self.configuration = value_lo; &[] },
            // CLEAR_FEATURE and SET_INTERFACE
            (0x00..=0x02, 1) | (0x01, 11) => &[],
            _ => return Response::Stall,
        };
        self.control_data.extend(&reply[..reply.len().min(self.request_len)]);
        Response::Ack
    }

    fn event(&mut self, code: u8, params: &[u8]) {
        let mut event = vec![code, params.len() as u8];
        event.extend_from_slice(params);
        self.events.push_back(event);
    }

    fn command_complete(&mut self, opcode: u16, ret: &[u8]) {
        let [lo, hi] = opcode.to_le_bytes();
        // One command credit, then opcode and status
        let mut params = vec![1, lo, hi, 0];
        params.extend_from_slice(ret);
        self.event(EVT_COMMAND_COMPLETE, &params);
    }

    fn hci_command(&mut self, command: &[u8]) {
        let &[lo, hi, _len, ..] = command else {
            return;
        };
        let opcode = u16::from_le_bytes([lo, hi]);
        debug!(target: "XHCI", "BT HCI command {opcode:04x}: {:02x?}", &command[3..]);

        match opcode {
            // Inquiry: finds nothing
            0x0401 => {
                self.event(EVT_COMMAND_STATUS, &[0, 1, lo, hi]);
                self.event(EVT_INQUIRY_COMPLETE, &[0, 0]);
            },
            // Reset
            0x0c03 => {
                self.events.clear();
                self.command_complete(opcode, &[]);
            },
            // Read Stored Link Key: max keys, keys read
            0x0c0d => self.command_complete(opcode, &[0xff, 0, 0, 0]),
            // Write/Delete Stored Link Key: number affected
            0x0c11 => self.command_complete(opcode, &[0]),
            0x0c12 => self.command_complete(opcode, &[0, 0]),
            // Read Local Name
            0x0c14 => self.command_complete(opcode, &[0; 248]),
            // Read Local Version: HCI ver/rev, LMP ver, manufacturer (Broadcom), LMP subver
            0x1001 => self.command_complete(opcode, &[0x03, 0xa7, 0x40, 0x03, 0x0f, 0x00, 0x0e, 0x43]),
            // Read Local Supported Features
            0x1003 => self.command_complete(opcode, &[0xff, 0xff, 0x8f, 0xfe, 0x9b, 0xf9, 0x00, 0x80]),
            // Read Buffer Size: ACL length, SCO length, ACL count, SCO count
            0x1005 => self.command_complete(opcode, &[0x53, 0x01, 64, 10, 0, 0, 0]),
            // Read BD_ADDR
            0x1009 => self.command_complete(opcode, &BD_ADDR),
            // Everything else, just succeeds
            // FIXME: should probably reject bogus commands
            _ => self.command_complete(opcode, &[]),
        }
    }
}
