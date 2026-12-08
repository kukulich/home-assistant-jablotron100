from __future__ import annotations

import asyncio
import binascii
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import copy
import datetime
from homeassistant import core
from homeassistant.const import (
	ATTR_BATTERY_LEVEL,
	CONF_PASSWORD,
	EVENT_HOMEASSISTANT_STOP,
	STATE_OFF,
	STATE_ON,
)
from homeassistant.components.alarm_control_panel import AlarmControlPanelState
from homeassistant.helpers.dispatcher import async_dispatcher_send, dispatcher_send
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.entity import DeviceInfo, Entity
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.typing import StateType, UNDEFINED
from homeassistant.helpers.entity_registry import EntityRegistry, async_entries_for_config_entry, async_get as async_get_entity_registry
from .storage import async_get_store
from .stream import JablotronReadStream, is_tcp_serial_port, open_serial_port
import math
import os
import stat
import threading
import time
from .code import validate_authorisation_code
from .const import (
	AUTODETECT_SERIAL_PORT,
	BATTERY_LEVEL_NO_BATTERY,
	BATTERY_LEVEL_NO_CHANGE_FROM_PREVIOUS_STATE,
	BATTERY_LEVELS_TO_IGNORE,
	BATTERY_LEVEL_STEP,
	CentralUnitData,
	COMMAND_ENABLE_DEVICE_STATE_PACKETS,
	COMMAND_GET_DEVICE_STATUS,
	COMMAND_GET_SECTIONS_AND_PG_OUTPUTS_STATES,
	COMMAND_HEARTBEAT,
	COMMAND_RESPONSE_DEVICE_STATUS,
	CONF_DEVICES,
	CONF_ENABLE_DEBUGGING,
	CONF_LOG_ALL_INCOMING_PACKETS,
	CONF_LOG_ALL_OUTCOMING_PACKETS,
	CONF_LOG_DEVICES_PACKETS,
	CONF_LOG_PG_OUTPUTS_PACKETS,
	CONF_LOG_SECTIONS_PACKETS,
	CONF_NUMBER_OF_DEVICES,
	CONF_NUMBER_OF_PG_OUTPUTS,
	CONF_PARTIALLY_ARMING_MODE,
	CONF_REQUIRE_CODE_TO_ARM,
	CONF_REQUIRE_CODE_TO_DISARM,
	CONF_SERIAL_PORT,
	CONF_UNIQUE_ID,
	DEFAULT_CONF_ENABLE_DEBUGGING,
	DEFAULT_CONF_REQUIRE_CODE_TO_ARM,
	DEFAULT_CONF_REQUIRE_CODE_TO_DISARM,
	DEVICE_INFO_KNOWN_SUBPACKETS,
	DEVICE_INFO_SUBPACKET_WIRELESS,
	DEVICE_INFO_SUBPACKET_REQUESTED,
	DEVICE_INFO_SUBPACKET_IDENTIFICATION,
	DEVICE_INFO_UNKNOWN_SUBPACKETS,
	DIAGNOSTICS_COMMAND_GET_INFO,
	DIAGNOSTICS_OFF,
	DIAGNOSTICS_ON,
	DOMAIN,
	DeviceConnection,
	DeviceData,
	DeviceFault,
	DeviceInfoType,
	DeviceNumber,
	DeviceStateEvent,
	DeviceStateFlag,
	DeviceType,
	DEVICE_STATE_EVENT_MASK,
	DEVICE_STATE_FLAGS_MASK,
	EVENT_WRONG_CODE,
	EMPTY_PACKET,
	EntityType,
	EventLoginType,
	HIDRAW_PATH,
	LOGGER,
	MAX_DEVICES,
	MAX_SECTIONS,
	PACKET_COMMAND,
	PACKET_DEVICES_SECTIONS,
	PACKET_DEVICES_STATES,
	PACKET_DEVICE_INFO,
	PACKET_DEVICE_STATE,
	PACKET_DIAGNOSTICS,
	PACKET_DIAGNOSTICS_COMMAND,
	PACKET_GET_DEVICES_SECTIONS,
	PACKET_GET_SYSTEM_INFO,
	PACKET_PG_OUTPUTS_STATES,
	PACKET_SECTIONS_STATES,
	PACKET_SYSTEM_INFO,
	PACKET_UI_CONTROL,
	PartiallyArmingMode,
	PG_OUTPUT_TURN_OFF,
	PG_OUTPUT_TURN_ON,
	SIGNAL_STRENGTH_STEP,
	STREAM_MAX_WORKERS,
	STREAM_PACKET_SIZE,
	STREAM_REOPEN_DELAY,
	STREAM_REOPEN_MAX_DELAY,
	STREAM_TIMEOUT,
	SYSTEM_DEVICE_NUMBER_RESERVED_MIN,
	SectionPrimaryState,
	SystemInfo,
	TIMEOUT_FOR_DEVICE_STATE_PACKETS,
	UI_CONTROL_AUTHORISATION_CODE,
	UI_CONTROL_AUTHORISATION_END,
	UI_CONTROL_MODIFY_SECTION,
	UI_CONTROL_TOGGLE_PG_OUTPUT,
)
from typing import Any, BinaryIO, Dict, Final, List, Mapping
from .errors import (
	InvalidBatteryLevel,
	SerialPortNotDetected,
	ServiceUnavailable,
	ShouldNotHappen,
)

STORAGE_VERSION: Final = 2
STORAGE_CENTRAL_UNIT_KEY: Final = "central_unit"
STORAGE_DEVICES_KEY: Final = "devices"
STORAGE_STATES_KEY: Final = "states"

KEEPALIVE_INTERVAL: Final = 60

DEVICE_IDENTIFICATION_FIELDS: Final = {
	0x02: DeviceData.MODEL,
	0x08: DeviceData.HARDWARE_VERSION,
	0x09: DeviceData.FIRMWARE_VERSION,
}

DEVICE_TYPE_TO_ENTITY_TYPE: Final = {
	DeviceType.MOTION_DETECTOR: EntityType.DEVICE_STATE_MOTION,
	DeviceType.WINDOW_OPENING_DETECTOR: EntityType.DEVICE_STATE_WINDOW,
	DeviceType.DOOR_OPENING_DETECTOR: EntityType.DEVICE_STATE_DOOR,
	DeviceType.KEYPAD_WITH_DOOR_OPENING_DETECTOR: EntityType.DEVICE_STATE_DOOR,
	DeviceType.GARAGE_DOOR_OPENING_DETECTOR: EntityType.DEVICE_STATE_GARAGE_DOOR,
	DeviceType.GLASS_BREAK_DETECTOR: EntityType.DEVICE_STATE_GLASS_BREAK,
	DeviceType.FLOOD_DETECTOR: EntityType.DEVICE_STATE_MOISTURE,
	DeviceType.GAS_DETECTOR: EntityType.DEVICE_STATE_GAS,
	DeviceType.SMOKE_DETECTOR: EntityType.DEVICE_STATE_SMOKE,
	DeviceType.LOCK: EntityType.DEVICE_STATE_LOCK,
	DeviceType.TAMPER: EntityType.DEVICE_STATE_TAMPER,
	DeviceType.THERMOSTAT: EntityType.DEVICE_STATE_THERMOSTAT,
	DeviceType.THERMOMETER: EntityType.DEVICE_STATE_THERMOMETER,
	DeviceType.SIREN_INDOOR: EntityType.DEVICE_STATE_INDOOR_SIREN_BUTTON,
	DeviceType.BUTTON: EntityType.DEVICE_STATE_BUTTON,
	DeviceType.KEY_FOB: EntityType.DEVICE_STATE_BUTTON,
	DeviceType.VALVE: EntityType.DEVICE_STATE_VALVE,
	DeviceType.CUSTOM: EntityType.DEVICE_STATE_CUSTOM,
}


class ParsedDeviceInfoPacket:

	def __init__(self, packet_type: DeviceInfoType, packet: bytes) -> None:
		self.type: DeviceInfoType = packet_type
		self.packet: bytes = packet


class JablotronSectionState:

	def __init__(self, state: SectionPrimaryState, pending: bool, arming: bool, triggered: bool, problem: bool, sabotage: bool, fire: bool) -> None:
		self.state: SectionPrimaryState = state
		self.arming: bool = arming
		self.pending: bool = pending
		self.triggered: bool = triggered
		self.problem: bool = problem
		self.sabotage: bool = sabotage
		self.fire: bool = fire


class JablotronCentralUnit:

	def __init__(self, unique_id: str, model: str, hardware_version: str, firmware_version: str) -> None:
		self.unique_id: str = unique_id
		self.model: str = model
		self.hardware_version: str = hardware_version
		self.firmware_version: str = firmware_version


class JablotronHassDevice:

	def __init__(
		self,
		device_id: str,
		device_name: str,
		translation_key: str,
		translation_placeholders: Mapping[str, str],
		battery_level: int | None = None,
		model: str | None = None,
		hardware_version: str | None = None,
		firmware_version: str | None = None,
	) -> None:
		self.id: str = device_id
		self.name: str = device_name
		self.translation_key = translation_key
		self.translation_placeholders = translation_placeholders
		self.battery_level: int | None = battery_level
		self.model: str | None = model
		self.hardware_version: str | None = hardware_version
		self.firmware_version: str | None = firmware_version


class JablotronControl:

	def __init__(self, central_unit: JablotronCentralUnit, hass_device: JablotronHassDevice | None, control_id: str, control_name: str | None = None) -> None:
		self.central_unit: JablotronCentralUnit = central_unit
		self.hass_device: JablotronHassDevice | None = hass_device
		self.id: str = control_id
		self.name: str | None = control_name


class JablotronAlarmControlPanel(JablotronControl):

	def __init__(self, central_unit: JablotronCentralUnit, hass_device: JablotronHassDevice, panel_id: str, section: int) -> None:
		self.section: int = section

		super().__init__(central_unit, hass_device, panel_id)


class JablotronProgrammableOutput(JablotronControl):

	def __init__(self, central_unit: JablotronCentralUnit, pg_output_id: str, pg_output_name: str, pg_output_number: int) -> None:
		self.pg_output_number: int = pg_output_number

		super().__init__(central_unit, None, pg_output_id, pg_output_name)


class JablotronBatteryState:

	def __init__(self, ok: bool, level: int) -> None:
		self.ok: bool = ok
		self.level: int = level


class Jablotron:

	def __init__(self, hass: core.HomeAssistant, config_entry_id: str, config: Mapping[str, Any], options: Mapping[str, Any]) -> None:
		self._hass: core.HomeAssistant = hass
		self._config_entry_id: str = config_entry_id
		self._config: Dict[str, Any] = dict(config)
		self._options: Dict[str, Any] = dict(options)
		self._main_thread = threading.current_thread()

		self._central_unit: JablotronCentralUnit | None = None
		self._device_hass_devices: Dict[str, JablotronHassDevice] = {}

		self.entities: Dict[EntityType, Dict[str, JablotronControl]] = {}
		for entity_type in EntityType.__members__.values():
			self.entities[entity_type] = {}

		self.entities_states: Dict[str, StateType | AlarmControlPanelState] = {}
		self.hass_entities: Dict[str, JablotronEntity] = {}

		self._serial_port: str | None = None

		self._stream_thread_pool_executor: ThreadPoolExecutor | None = None
		self._detection_future: asyncio.Future[Any] | None = None
		self._remove_stop_listener: Callable[[], None] | None = None
		self._stream_stop_event: threading.Event = threading.Event()
		self._stream_data_updating_event: threading.Event = threading.Event()
		self._stream_diagnostics_event: threading.Event = threading.Event()

		self._store = async_get_store(hass, STORAGE_VERSION)
		self._stored_data = self._store.data

		self._central_unit_data: Dict[CentralUnitData, Any] = {}
		self._devices_data: Dict[str, Dict[DeviceData, Any]] = {}

		self.last_update_success: bool = False
		self.in_service_mode = False

		self._last_authorized_user_or_device: str | None = None
		self._authorisation_lock = threading.Lock()
		self._login_failed = threading.Event()
		self._authorisation_restore_pending = False

	def signal_entities_added(self) -> str:
		return "{}_{}_entities_added".format(DOMAIN, self._config_entry_id)

	def is_code_required_for_disarm(self) -> bool:
		return self._options.get(CONF_REQUIRE_CODE_TO_DISARM, DEFAULT_CONF_REQUIRE_CODE_TO_DISARM)

	def is_code_required_for_arm(self) -> bool:
		return self._options.get(CONF_REQUIRE_CODE_TO_ARM, DEFAULT_CONF_REQUIRE_CODE_TO_ARM)

	def partially_arming_mode(self) -> PartiallyArmingMode:
		return PartiallyArmingMode(self._options.get(CONF_PARTIALLY_ARMING_MODE, PartiallyArmingMode.NIGHT_MODE.value))

	def code_contains_asterisk(self) -> bool:
		return self._config[CONF_PASSWORD].find("*") != -1

	def last_authorized_user_or_device(self) -> str | None:
		return self._last_authorized_user_or_device

	async def initialize(self) -> None:
		async def shutdown_event(_):
			await self.async_shutdown()

		self._remove_stop_listener = self._hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, shutdown_event)
		try:
			await self._initialize()
		except BaseException:
			await self.async_shutdown()
			raise

	async def _initialize(self) -> None:
		await self._load_stored_data()

		if self._config[CONF_SERIAL_PORT] == AUTODETECT_SERIAL_PORT:
			self._serial_port = await self._detect_serial_port()
			if self._serial_port is None:
				raise SerialPortNotDetected("No Jablotron USB device detected")
		else:
			self._serial_port = self._config[CONF_SERIAL_PORT]
			assert self._serial_port is not None

			# The hidraw device numbering can change across reboots when other USB
			# HID devices are connected. If the configured path no longer exists,
			# transparently fall back to autodetection by USB vendor/product ID so
			# the user does not have to reconfigure. We only trigger the fallback
			# when the configured device node is missing — custom paths (e.g.
			# Docker bind-mounts like /dev/jablotron or udev symlinks) cannot be
			# verified via sysfs and must be trusted as long as they exist.
			if (
				not is_tcp_serial_port(self._serial_port)
				and not await self._hass.async_add_executor_job(os.path.exists, self._serial_port)
			):
				LOGGER.warning(
					"Configured serial port %s does not exist, attempting autodetection",
					self._serial_port,
				)
				detected_serial_port = await self._detect_serial_port()
				if detected_serial_port is not None:
					LOGGER.warning(
						"Using autodetected serial port %s instead of configured %s",
						detected_serial_port,
						self._config[CONF_SERIAL_PORT],
					)
					self._serial_port = detected_serial_port

		await self._async_run_detection(self._detect_central_unit)
		await self._detect_and_create_devices_and_sections_and_pg_outputs()
		self._create_central_unit_sensors()

		# Initialize stream threads
		stream_thread_pool_executor = ThreadPoolExecutor(max_workers=STREAM_MAX_WORKERS)
		self._stream_thread_pool_executor = stream_thread_pool_executor
		stream_thread_pool_executor.submit(self._read_packets)
		stream_thread_pool_executor.submit(self._keepalive)

		self.last_update_success = True

	async def _async_run_detection[T](self, detector: Callable[[], T]) -> T:
		if self._stream_stop_event.is_set():
			raise ServiceUnavailable("Initialization stopped")
		future = self._hass.async_add_executor_job(detector)
		self._detection_future = future
		result = await asyncio.shield(future)
		self._detection_future = None
		if self._stream_stop_event.is_set():
			raise ServiceUnavailable("Initialization stopped")
		return result

	async def _detect_and_create_devices_and_sections_and_pg_outputs(self):
		await self._async_run_detection(self._detect_devices)
		await self._create_devices()
		# We need to detect devices first
		packets = await self._async_run_detection(self._detect_sections_and_pg_outputs)
		for packet in packets:
			if self._is_sections_states_packet(packet):
				self._create_sections(packet)
			elif self._is_pg_outputs_states_packet(packet):
				self._parse_pg_outputs_states_packet(packet)

		# We have to create PG outputs even when no packet arrived
		await self._create_pg_outputs()

	def central_unit(self) -> JablotronCentralUnit:
		assert self._central_unit is not None

		return self._central_unit

	def central_unit_device_id(self) -> str:
		return dr.async_get_device_id_by_identifier(
			self._hass,
			(DOMAIN, self.central_unit().unique_id),
			config_entry_id=self._config_entry_id,
		)

	def shutdown_and_clean(self) -> None:
		self.shutdown()

		unique_id = self._get_unique_id()
		if unique_id in self._stored_data:
			del self._stored_data[unique_id]
			self._store_data_to_store_threadsafe()

	def shutdown(self) -> None:
		self._stream_stop_event.set()
		self._stream_data_updating_event.set()
		self._stream_diagnostics_event.set()
		self.last_update_success = False

		if self._stream_thread_pool_executor is not None:
			self._stream_thread_pool_executor.shutdown(wait=False, cancel_futures=True)

	async def async_shutdown(self) -> None:
		self.shutdown()
		if self._remove_stop_listener is not None:
			self._remove_stop_listener()
			self._remove_stop_listener = None
		if self._detection_future is not None:
			await asyncio.shield(asyncio.gather(self._detection_future, return_exceptions=True))
			self._detection_future = None
		executor = self._stream_thread_pool_executor
		if executor is not None:
			await self._hass.async_add_executor_job(executor.shutdown, True)
			self._stream_thread_pool_executor = None

	def subscribe_hass_entity_for_updates(self, control_id: str, hass_entity: JablotronEntity) -> None:
		self.hass_entities[control_id] = hass_entity

	def modify_alarm_control_panel_section_state(self, section: int, state: AlarmControlPanelState, entered_code: str | None) -> None:
		configured_code = self._config[CONF_PASSWORD]
		assert isinstance(configured_code, str)

		code = configured_code if entered_code is None else entered_code

		try:
			validate_authorisation_code(code)
			validate_authorisation_code(configured_code)
		except ValueError:
			self._login_error()
			return

		int_packets = {
			AlarmControlPanelState.DISARMED: 143,
			AlarmControlPanelState.ARMED_AWAY: 159,
			AlarmControlPanelState.ARMED_HOME: 175,
			AlarmControlPanelState.ARMED_NIGHT: 175,
		}

		with self._authorisation_lock:
			if self._stream_stop_event.is_set():
				return

			self._login_failed.clear()
			self._authorisation_restore_pending = True
			try:
				self._send_packets([
					self.create_packet_ui_control(UI_CONTROL_AUTHORISATION_END),
					self.create_packet_authorisation_code(code),
				])
				if self._stream_stop_event.wait(1.0):
					return

				if code == configured_code:
					self._authorisation_restore_pending = False

				if not self._login_failed.is_set():
					modify_packet = self.int_to_bytes(int_packets[state] + section)
					self._send_packet(self.create_packet_ui_control(UI_CONTROL_MODIFY_SECTION, modify_packet))
			finally:
				if not self._stream_stop_event.is_set():
					try:
						if code != configured_code:
							self._send_packets([
								self.create_packet_ui_control(UI_CONTROL_AUTHORISATION_END),
								*self.create_packets_keepalive(configured_code),
							])
							self._authorisation_restore_pending = False
					finally:
						self._stream_stop_event.wait(1.0)

			if not self._stream_stop_event.is_set():
				self._send_packet(self.create_packet_command(COMMAND_GET_SECTIONS_AND_PG_OUTPUTS_STATES))

	def toggle_pg_output(self, pg_output_number: int, state: str) -> None:
		pg_output_number_packet = self.int_to_bytes(pg_output_number - 1)
		state_packet = PG_OUTPUT_TURN_ON if state == STATE_ON else PG_OUTPUT_TURN_OFF

		packet = self.create_packet_ui_control(UI_CONTROL_TOGGLE_PG_OUTPUT, pg_output_number_packet + state_packet)

		with self._authorisation_lock:
			if not self._stream_stop_event.is_set():
				if self._authorisation_restore_pending:
					raise ServiceUnavailable("Configured authorisation has not been restored")
				self._send_packet(packet)

	def reset_problem_sensor(self, control: JablotronControl) -> None:
		self._update_entity_state(control.id, STATE_OFF)

	def _update_all_hass_entities(self) -> None:
		for hass_entity in self.hass_entities.values():
			hass_entity.refresh_state()

	async def _load_stored_data(self) -> None:
		await self._store.async_load()

		unique_id = self._get_unique_id()

		if unique_id not in self._stored_data:
			return

		if STORAGE_CENTRAL_UNIT_KEY in self._stored_data[unique_id]:
			self._central_unit_data = copy.deepcopy(self._stored_data[unique_id][STORAGE_CENTRAL_UNIT_KEY])

		if STORAGE_DEVICES_KEY in self._stored_data[unique_id]:
			self._devices_data = copy.deepcopy(self._stored_data[unique_id][STORAGE_DEVICES_KEY])

		if STORAGE_STATES_KEY in self._stored_data[unique_id]:
			self.entities_states = copy.deepcopy(self._stored_data[unique_id][STORAGE_STATES_KEY])

	def _get_unique_id(self) -> str:
		return self._config[CONF_UNIQUE_ID] if CONF_UNIQUE_ID in self._config else self._config[CONF_SERIAL_PORT]

	def _detect_central_unit(self) -> None:
		stop_event = threading.Event()
		thread_pool_executor = ThreadPoolExecutor(max_workers=STREAM_MAX_WORKERS)

		def reader_thread() -> JablotronCentralUnit | None:
			model = None
			hardware_version = None
			firmware_version = None

			stream = self._open_read_stream(stop_event)

			try:
				while not stop_event.is_set():
					raw_packet = stream.read(STREAM_PACKET_SIZE)
					if raw_packet is None:
						break
					if not raw_packet:
						raise ServiceUnavailable("Serial stream closed during central unit detection")
					packets = self.get_packets_from_packet(raw_packet)

					for packet in packets:
						self._log_incoming_packet(packet)

						if packet[:1] != PACKET_SYSTEM_INFO:
							continue

						try:
							info_type = SystemInfo(self.bytes_to_int(packet[2:3]))
							if info_type == SystemInfo.MODEL:
								model = self.decode_info_packet_string(packet)
							elif info_type == SystemInfo.HARDWARE_VERSION:
								hardware_version = self.decode_info_packet_string(packet)
							elif info_type == SystemInfo.FIRMWARE_VERSION:
								firmware_version = self.decode_info_packet_string(packet)
						except (KeyError, TypeError):
							# Unknown/Ignored info type packet
							pass
						except UnicodeDecodeError:
							# Try again
							pass

					if model is not None and hardware_version is not None and firmware_version is not None:
						break
			finally:
				stream.close()

			if model is None or hardware_version is None or firmware_version is None:
				return None

			return JablotronCentralUnit(self._get_unique_id(), model, hardware_version, firmware_version)

		def writer_thread() -> None:
			while not stop_event.is_set():
				self._send_packets([
					self.create_packet_get_system_info(SystemInfo.MODEL),
					self.create_packet_get_system_info(SystemInfo.HARDWARE_VERSION),
					self.create_packet_get_system_info(SystemInfo.FIRMWARE_VERSION),
				])
				stop_event.wait(1)

		try:
			reader = thread_pool_executor.submit(reader_thread)
			thread_pool_executor.submit(writer_thread)

			self._central_unit = reader.result(STREAM_TIMEOUT)

		except (IndexError, FileNotFoundError, IsADirectoryError, UnboundLocalError, OSError) as ex:
			LOGGER.exception("Service unavailable: %s", ex)
			raise ServiceUnavailable

		finally:
			stop_event.set()
			thread_pool_executor.shutdown(wait=True, cancel_futures=True)

		if self._central_unit is None:
			raise ServiceUnavailable("Central unit detection stopped")
		central_unit = self.central_unit()

		LOGGER.debug("Central unit: {} (hardware: {}, firmware: {})".format(central_unit.model, central_unit.hardware_version, central_unit.firmware_version))

	def _detect_sections_and_pg_outputs(self) -> List[bytes]:
		stop_event = threading.Event()
		thread_pool_executor = ThreadPoolExecutor(max_workers=STREAM_MAX_WORKERS)

		def reader_thread() -> List[bytes] | None:
			states_packets = None

			stream = self._open_read_stream(stop_event)

			try:
				while not stop_event.is_set():
					raw_packet = stream.read(STREAM_PACKET_SIZE)
					if raw_packet is None:
						break
					if not raw_packet:
						raise ServiceUnavailable("Serial stream closed during section detection")
					read_packets = self.get_packets_from_packet(raw_packet)
					for read_packet in read_packets:
						self._log_incoming_packet(read_packet)

						if self._is_sections_states_packet(read_packet):
							states_packets = read_packets
							break

					if states_packets is not None:
						break

			finally:
				stream.close()

			return states_packets

		def writer_thread() -> None:
			while not stop_event.is_set():
				self._send_packet(self.create_packet_command(COMMAND_GET_SECTIONS_AND_PG_OUTPUTS_STATES))
				stop_event.wait(1)

		try:
			reader = thread_pool_executor.submit(reader_thread)
			thread_pool_executor.submit(writer_thread)

			packets = reader.result(STREAM_TIMEOUT)

		except (IndexError, FileNotFoundError, IsADirectoryError, UnboundLocalError, OSError) as ex:
			LOGGER.exception("Service unavailable: %s", ex)
			raise ServiceUnavailable

		finally:
			stop_event.set()
			thread_pool_executor.shutdown(wait=True, cancel_futures=True)

		if packets is None:
			raise ShouldNotHappen

		return packets

	def _create_sections(self, packet: bytes) -> None:
		sections_states = self._convert_sections_states_packet_to_sections_states(packet)

		for section, section_state in sections_states.items():
			self._create_section(section, section_state)

	def _create_section(self, section: int, section_state: JablotronSectionState) -> bool:
		section_alarm_id = self._get_section_alarm_id(section)
		section_problem_sensor_id = self._get_section_problem_sensor_id(section)
		section_fire_sensor_id = self._get_section_fire_sensor_id(section)

		section_has_smoke_detector = self._is_smoke_detector_in_section(section)

		if (
			section_alarm_id in self.entities[EntityType.ALARM_CONTROL_PANEL]
			and section_problem_sensor_id in self.entities[EntityType.PROBLEM]
			and (not section_has_smoke_detector or section_fire_sensor_id in self.entities[EntityType.FIRE])
		):
			return False

		section_hass_device = self._create_section_hass_device(section)

		if section_alarm_id not in self.entities[EntityType.ALARM_CONTROL_PANEL]:
			self.entities[EntityType.ALARM_CONTROL_PANEL][section_alarm_id] = JablotronAlarmControlPanel(
				self.central_unit(),
				section_hass_device,
				section_alarm_id,
				section,
			)
			self._set_entity_initial_state(section_alarm_id, self._convert_jablotron_section_state_to_alarm_state(section_state, self.partially_arming_mode()))

		self._add_entity(
			section_hass_device,
			EntityType.PROBLEM,
			section_problem_sensor_id,
			self._convert_jablotron_section_state_to_problem_sensor_state(section_state),
		)

		if section_has_smoke_detector:
			self._add_entity(
				section_hass_device,
				EntityType.FIRE,
				section_fire_sensor_id,
				self._convert_jablotron_section_state_to_fire_sensor_state(section_state),
			)

		return True

	async def _create_pg_outputs(self) -> None:
		output_count = self._config.get(CONF_NUMBER_OF_PG_OUTPUTS, 0)
		known_ids = set(self.entities[EntityType.PROGRAMMABLE_OUTPUT]) | set(self.hass_entities) | set(self.entities_states)
		known_ids.update(self._stored_data.get(self._get_unique_id(), {}).get(STORAGE_STATES_KEY, {}))
		registry = async_get_entity_registry(self._hass)
		unique_id_prefix = "{}.{}.".format(DOMAIN, self.central_unit().unique_id)
		for registry_entry in async_entries_for_config_entry(registry, self._config_entry_id):
			if registry_entry.platform == DOMAIN and registry_entry.domain == "switch" and registry_entry.unique_id.startswith(unique_id_prefix):
				known_ids.add(registry_entry.unique_id.removeprefix(unique_id_prefix))
		for entity_id in known_ids:
			output_number = entity_id.removeprefix("pg_output_")
			if output_number.isdecimal() and int(output_number) > output_count and entity_id == self._get_pg_output_id(int(output_number)):
				await self._remove_entity(EntityType.PROGRAMMABLE_OUTPUT, entity_id)

		if not self._has_pg_outputs():
			return

		for pg_output_number in range(1, self._config[CONF_NUMBER_OF_PG_OUTPUTS] + 1):
			pg_output_id = self._get_pg_output_id(pg_output_number)

			if pg_output_id in self.entities[EntityType.PROGRAMMABLE_OUTPUT]:
				continue

			self.entities[EntityType.PROGRAMMABLE_OUTPUT][pg_output_id] = JablotronProgrammableOutput(
				self.central_unit(),
				pg_output_id,
				self._get_pg_output_name(pg_output_number),
				pg_output_number,
			)

			self._set_entity_initial_state(pg_output_id, STATE_OFF)

	def _send_signal_entities_added(self) -> None:
		if self._main_thread == threading.current_thread():
			async_dispatcher_send(self._hass, self.signal_entities_added())
		else:
			dispatcher_send(self._hass, self.signal_entities_added())

	def _detect_devices(self) -> None:
		not_ignored_devices = self._get_not_ignored_devices()
		expected_device_numbers = set(not_ignored_devices)
		not_ignored_devices_count = len(not_ignored_devices)

		if not_ignored_devices_count == 0:
			if self._devices_data:
				self._devices_data = {}
				self._store_devices_data()
			return

		required_data = {DeviceData.CONNECTION, DeviceData.SIGNAL_STRENGTH, DeviceData.BATTERY, DeviceData.BATTERY_LEVEL, DeviceData.SECTION}
		if (
			set(self._devices_data) == {self._get_device_id(number) for number in not_ignored_devices}
			and all(required_data <= data.keys() and data[DeviceData.SECTION] is not None for data in self._devices_data.values())
		):
			return

		stop_event = threading.Event()
		thread_pool_executor = ThreadPoolExecutor(max_workers=STREAM_MAX_WORKERS)

		estimated_duration = math.ceil(not_ignored_devices_count / 10) + 1
		highest_device_number = max(not_ignored_devices)
		positions_per_packet = (STREAM_PACKET_SIZE - 3) * 2
		# Parameters are inclusive positions; odd starts keep both nibbles aligned.
		section_map_ranges = {
			start: min(start + positions_per_packet - 1, highest_device_number)
			for start in range(1, highest_device_number + 1, positions_per_packet)
		}
		device_status_packets: Dict[int, bytes] = {}
		device_sections: Dict[int, int] = {}
		received_section_packet_lengths: Dict[int, int] = {}
		device_identification: Dict[str, Dict[DeviceData, str]] = {}

		def reader_thread() -> None:
			stream = self._open_read_stream(stop_event)

			try:
				while not stop_event.is_set():
					raw_packet = stream.read(STREAM_PACKET_SIZE)
					if raw_packet is None:
						break
					if not raw_packet:
						raise ServiceUnavailable("Serial stream closed during device detection")
					parsed_packets = self.get_packets_from_packet(raw_packet)

					for parsed_packet in parsed_packets:
						self._log_incoming_packet(parsed_packet)

						if self._is_device_status_packet(parsed_packet):
							device_number = self._parse_device_number_from_device_status_packet(parsed_packet)
							if device_number in expected_device_numbers:
								device_status_packets[device_number] = parsed_packet
						elif self._is_device_info_packet(parsed_packet):
							device_number = self._parse_device_number_from_device_info_packet(parsed_packet)
							if device_number in expected_device_numbers:
								metadata = self._parse_device_identification_from_packet(parsed_packet)
								device_identification.setdefault(self._get_device_id(device_number), {}).update(metadata)
						elif self._is_devices_sections_packet(parsed_packet):
							if not (3 <= len(parsed_packet) <= STREAM_PACKET_SIZE and len(parsed_packet) == parsed_packet[1] + 2):
								self._log_debug_with_packet("Ignoring malformed device section-map packet", parsed_packet)
								continue
							start = parsed_packet[2]
							end = section_map_ranges.get(start)
							if end is None:
								self._log_debug_with_packet("Ignoring unrequested device section-map packet", parsed_packet)
								continue
							received_section_packet_lengths[start] = max(
								received_section_packet_lengths.get(start, 0), len(parsed_packet),
							)
							for offset, sections in enumerate(parsed_packet[3:]):
								for nibble in (0, 1):
									device_number = start + offset * 2 + nibble
									# The final high nibble may be padding after an odd end.
									if device_number <= end:
										device_sections[device_number] = ((sections >> (nibble * 4)) & 0x0f) + 1

					if set(device_status_packets) == expected_device_numbers and expected_device_numbers <= device_sections.keys():
						break

			finally:
				stream.close()

		def writer_thread() -> None:
			self._send_packet(self.create_packet_authorisation_code(self._config[CONF_PASSWORD]))

			while not stop_event.is_set():
				packets_to_send = []

				for number_of_not_ignored_device in not_ignored_devices:
					packets_to_send.append(self.create_packet_device_info(number_of_not_ignored_device))

				packets_to_send.extend(self.create_packet(
					PACKET_GET_DEVICES_SECTIONS,
					self.int_to_bytes(start) + self.int_to_bytes(end),
				) for start, end in section_map_ranges.items())

				self._send_packets(packets_to_send)
				stop_event.wait(estimated_duration)

		try:
			try:
				reader = thread_pool_executor.submit(reader_thread)
				thread_pool_executor.submit(writer_thread)

				reader.result(estimated_duration * 2)

			finally:
				# Join workers before reading their progress for timeout diagnostics.
				stop_event.set()
				thread_pool_executor.shutdown(wait=True, cancel_futures=True)

		except TimeoutError as ex:
			missing_status_positions = sorted(expected_device_numbers - device_status_packets.keys())
			message = "Device discovery timed out. Missing status replies for positions: {}.".format(missing_status_positions or "none")
			if len(section_map_ranges) == 1:
				minimum_sections_packet_length = 3 + math.ceil(highest_device_number / 2)
				received_sections_packet_length = received_section_packet_lengths.get(1)
				if received_sections_packet_length is None:
					message += " No complete section map received; expected coverage through position {} (at least {} bytes).".format(
						highest_device_number,
						minimum_sections_packet_length,
					)
				else:
					covered_positions = min(highest_device_number, (received_sections_packet_length - 3) * 2)
					message += " Section map covers {} positions ({} bytes); expected coverage through position {} (at least {} bytes).".format(
						covered_positions,
						received_sections_packet_length,
						highest_device_number,
						minimum_sections_packet_length,
					)
			else:
				received_ranges = [
					(start, min(section_map_ranges[start], start + (length - 3) * 2 - 1))
					for start, length in sorted(received_section_packet_lengths.items()) if length > 3
				]
				message += " Section-map ranges received: {}; requested ranges: {}.".format(
					received_ranges or "none", list(section_map_ranges.items()),
				)
			missing_section_positions = sorted(expected_device_numbers - device_sections.keys())
			if missing_section_positions:
				message += (
					" Positions missing from section map: {}."
					" Check device positions against F-Link/J-Link and set unused positions to Empty using Reconfigure."
				).format(missing_section_positions)
			LOGGER.exception("Service unavailable: %s", message)
			raise ServiceUnavailable(message) from ex

		except (IndexError, FileNotFoundError, IsADirectoryError, UnboundLocalError, OSError) as ex:
			LOGGER.exception("Service unavailable: %s", ex)
			raise ServiceUnavailable

		if set(device_status_packets) != expected_device_numbers or not expected_device_numbers <= device_sections.keys():
			raise ShouldNotHappen

		devices_data: Dict[str, Dict[DeviceData, Any]] = {}

		for device_number, packet in device_status_packets.items():
			device_id = self._get_device_id(device_number)
			device_connection = self._parse_device_connection_type_from_device_status_packet(packet)

			devices_data[device_id] = {
				DeviceData.CONNECTION: device_connection,
				DeviceData.SIGNAL_STRENGTH: None,
				DeviceData.BATTERY: False,
				DeviceData.BATTERY_LEVEL: None,
				DeviceData.SECTION: device_sections[device_number],
			}

			if device_connection == DeviceConnection.WIRELESS:
				signal_strength = self._parse_device_signal_strength_from_device_status_packet(packet)
				devices_data[device_id][DeviceData.SIGNAL_STRENGTH] = signal_strength

				battery_state = self._parse_device_battery_level_from_device_status_packet(packet)
				if battery_state is not None:
					devices_data[device_id][DeviceData.BATTERY] = True
					devices_data[device_id][DeviceData.BATTERY_LEVEL] = battery_state.level

		for device_id, data in devices_data.items():
			previous_data = self._devices_data.get(device_id, {})
			for field in DEVICE_IDENTIFICATION_FIELDS.values():
				if field in previous_data:
					data[field] = previous_data[field]
			data.update(device_identification.get(device_id, {}))

		self._devices_data = devices_data
		self._store_devices_data()

	async def _create_devices(self) -> None:
		device_registry = dr.async_get(self._hass)
		registry = async_get_entity_registry(self._hass)
		known_ids = {entity_id for controls in self.entities.values() for entity_id in controls} | set(self.hass_entities) | set(self.entities_states)
		known_ids.update(self._stored_data.get(self._get_unique_id(), {}).get(STORAGE_STATES_KEY, {}))
		unique_id_prefix = "{}.{}.".format(DOMAIN, self.central_unit().unique_id)
		for registry_entry in async_entries_for_config_entry(registry, self._config_entry_id):
			if registry_entry.platform == DOMAIN and registry_entry.unique_id.startswith(unique_id_prefix):
				known_ids.add(registry_entry.unique_id.removeprefix(unique_id_prefix))

		for device_number in range(self._config[CONF_NUMBER_OF_DEVICES] + 1, MAX_DEVICES + 1):
			device_entity_ids = {
				self._get_device_state_sensor_id(device_number),
				self._get_device_problem_sensor_id(device_number),
				self._get_device_signal_strength_sensor_id(device_number),
				self._get_device_power_supply_sensor_id(device_number),
				self._get_device_battery_problem_sensor_id(device_number),
				self._get_device_battery_level_sensor_id(device_number),
				self._get_device_temperature_sensor_id(device_number),
				self._get_device_battery_standby_voltage_sensor_id(device_number),
				self._get_device_battery_load_voltage_sensor_id(device_number),
				self._get_device_pulse_sensor_id(device_number),
				self._get_device_pulse_sensor_id(device_number, 1),
			}
			for entity_id in known_ids & device_entity_ids:
				await self._remove_entity(None, entity_id)
			device_id = self._get_device_id(device_number)
			existing_device = device_registry.async_get_device_by_identifier((DOMAIN, device_id), self._config_entry_id)
			if existing_device is not None:
				device_registry.async_remove_device(existing_device.id)
			self._device_hass_devices.pop(device_id, None)

		for device_number in range(1, self._config[CONF_NUMBER_OF_DEVICES] + 1):
			device_problem_sensor_id = self._get_device_problem_sensor_id(device_number)

			device_id = self._get_device_id(device_number)
			device_type = self._get_device_type(device_number)

			if self._is_device_ignored(device_number):
				existing_device = device_registry.async_get_device_by_identifier((DOMAIN, device_id), self._config_entry_id)
				if existing_device is not None:
					device_registry.async_remove_device(existing_device.id)

				continue

			if device_id not in self._device_hass_devices:
				self._device_hass_devices[device_id] = self._create_device_hass_device(device_number)

			hass_device = self._device_hass_devices[device_id]

			# Problem sensor
			self._add_entity(
				hass_device,
				EntityType.PROBLEM,
				device_problem_sensor_id,
				STATE_OFF,
			)

			# State sensor
			if self._is_device_with_state(device_number):
				state_entity_type = self._get_device_state_entity_type(device_type)
				assert state_entity_type is not None

				self._add_entity(
					hass_device,
					state_entity_type,
					self._get_device_state_sensor_id(device_number),
					STATE_OFF,
				)
			else:
				await self._remove_entity(None, self._get_device_state_sensor_id(device_number))

			# Signal strength sensor
			device_signal_strength_sensor_id = self._get_device_signal_strength_sensor_id(device_number)
			if self.is_wireless_device(device_number):
				self._add_entity(
					hass_device,
					EntityType.SIGNAL_STRENGTH,
					device_signal_strength_sensor_id,
					self._devices_data[device_id][DeviceData.SIGNAL_STRENGTH],
				)
			else:
				await self._remove_entity(EntityType.SIGNAL_STRENGTH, device_signal_strength_sensor_id)

			# Battery sensors
			device_battery_problem_sensor_id = self._get_device_battery_problem_sensor_id(device_number)
			device_battery_level_sensor_id = self._get_device_battery_level_sensor_id(device_number)
			if self.is_device_with_battery(device_number):
				self._add_battery_entities(device_number, JablotronBatteryState(True, self._devices_data[device_id][DeviceData.BATTERY_LEVEL]))
			else:
				await self._remove_entity(EntityType.BATTERY_PROBLEM, device_battery_problem_sensor_id)
				await self._remove_entity(EntityType.BATTERY_LEVEL, device_battery_level_sensor_id)

			# Battery voltage sensors
			device_battery_standby_voltage_sensor_id = self._get_device_battery_standby_voltage_sensor_id(device_number)
			device_battery_load_voltage_sensor_id = self._get_device_battery_load_voltage_sensor_id(device_number)
			if (
				self.is_device_with_battery(device_number)
				and device_type in (DeviceType.SIREN_OUTDOOR, DeviceType.SIREN_INDOOR)
			):
				self._add_battery_voltage_entities(device_number)
			else:
				await self._remove_entity(EntityType.BATTERY_STANDBY_VOLTAGE, device_battery_standby_voltage_sensor_id)
				await self._remove_entity(EntityType.BATTERY_LOAD_VOLTAGE, device_battery_load_voltage_sensor_id)

			# Temperature sensor
			device_temperature_sensor_id = self._get_device_temperature_sensor_id(device_number)
			if device_type in (DeviceType.THERMOMETER, DeviceType.THERMOSTAT, DeviceType.SMOKE_DETECTOR):
				self._add_entity(
					hass_device,
					EntityType.TEMPERATURE,
					device_temperature_sensor_id,
				)
			else:
				await self._remove_entity(EntityType.TEMPERATURE, device_temperature_sensor_id)

			# Pulses sensor
			if device_type == DeviceType.ELECTRICITY_METER_WITH_PULSE_OUTPUT:
				self._add_pulse_to_electricity_meter(device_number)
			else:
				# We can add only two sensors currently
				await self._remove_entity(EntityType.PULSES, self._get_device_pulse_sensor_id(device_number))
				await self._remove_entity(EntityType.PULSES, self._get_device_pulse_sensor_id(device_number, 1))

	def _create_central_unit_sensors(self) -> None:
		if CentralUnitData.BATTERY not in self._central_unit_data:
			self._central_unit_data[CentralUnitData.BATTERY] = False
			self._central_unit_data[CentralUnitData.BATTERY_LEVEL] = None
		if CentralUnitData.BUSES not in self._central_unit_data:
			self._central_unit_data[CentralUnitData.BUSES] = [1]

		self._add_entity(
			None,
			EntityType.EVENT_LOGIN,
			"login",
			# Fake state so the entity is available
			STATE_ON,
		)

		self._add_entity(
			None,
			EntityType.POWER_SUPPLY,
			self._get_device_power_supply_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
			STATE_OFF,
		)

		if self._central_unit_data[CentralUnitData.BATTERY]:
			self._add_entity(
				None,
				EntityType.BATTERY_PROBLEM,
				self._get_device_battery_problem_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
			)

			self._add_entity(
				None,
				EntityType.BATTERY_LEVEL,
				self._get_device_battery_level_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
			)

			self._add_entity(
				None,
				EntityType.BATTERY_STANDBY_VOLTAGE,
				self._get_device_battery_standby_voltage_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
			)

			self._add_entity(
				None,
				EntityType.BATTERY_LOAD_VOLTAGE,
				self._get_device_battery_load_voltage_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
			)

		for bus_number in self._central_unit_data[CentralUnitData.BUSES]:
			self._add_central_unit_bus_entities(bus_number)

		if self._get_central_unit_lan_connection_device_number() is not None:
			if CentralUnitData.LAN_IP not in self._central_unit_data:
				self._central_unit_data[CentralUnitData.LAN_IP] = False

			self._add_entity(
				None,
				EntityType.LAN_CONNECTION,
				self._get_lan_connection_id(),
				STATE_ON,
			)

			if self._central_unit_data[CentralUnitData.LAN_IP]:
				self._add_entity(
					None,
					EntityType.LAN_IP,
					self._get_lan_connection_ip_id(),
				)

		if self._get_central_unit_gsm_device_number() is not None:
			self._add_entity(
				None,
				EntityType.GSM_SIGNAL,
				self._get_gsm_signal_sensor_id(),
				STATE_ON,
			)

			self._add_entity(
				None,
				EntityType.GSM_SIGNAL_STRENGTH,
				self._get_gsm_signal_strength_sensor_id(),
				100,
			)

	def _force_devices_status_update(self) -> None:
		packets = []

		if self._is_central_unit_101_or_similar():
			power_supply_device_number = self._get_central_unit_power_supply_device_number()
			if power_supply_device_number is not None:
				packets.append(self.create_packet_device_info(power_supply_device_number))

			gsm_device_number = self._get_central_unit_gsm_device_number()
			if gsm_device_number is not None:
				packets.append(self.create_packet_device_info(gsm_device_number))

			lan_connection_device_number = self._get_central_unit_lan_connection_device_number()
			if lan_connection_device_number is not None:
				packets.append(self.create_packet_device_info(lan_connection_device_number))

		for device_number in self._get_not_ignored_devices():
			if self.is_wireless_device(device_number):
				packets.append(self.create_packet_device_info(device_number))

		if len(packets) > 0:
			self._send_packets(packets)

	def _force_devices_info_update(self) -> None:
		devices_to_update = []

		for device_number in self._get_not_ignored_devices():
			device_type = self._get_device_type(device_number)

			if device_type in (DeviceType.THERMOMETER, DeviceType.THERMOSTAT, DeviceType.SMOKE_DETECTOR, DeviceType.SIREN_OUTDOOR, DeviceType.SIREN_INDOOR):
				devices_to_update.append(device_number)

		if self._is_central_unit_103_or_similar():
			lan_connection_device_number = self._get_central_unit_lan_connection_device_number()
			gsm_device_number = self._get_central_unit_gsm_device_number()
			assert lan_connection_device_number is not None
			assert gsm_device_number is not None

			devices_to_update.append(lan_connection_device_number)
			devices_to_update.append(gsm_device_number)

		for device_number in devices_to_update:
			if self._stream_stop_event.is_set():
				return
			self._stream_diagnostics_event.clear()

			self._send_packets([
				self._create_packet_device_diagnostics_start(device_number),
				self._create_packet_device_diagnostics_force_info(device_number),
			])

			# Wait up to 2 seconds for the diagnostics response packet.
			# The previous "while ... wait(0.5): break" pattern always exited
			# after a single 0.5s wait regardless of whether the event fired.
			self._stream_diagnostics_event.wait(2.0)
			if self._stream_stop_event.is_set():
				return

			self._send_packet(self._create_packet_device_diagnostics_end(device_number))

	def _has_pg_outputs(self) -> bool:
		if CONF_NUMBER_OF_PG_OUTPUTS not in self._config:
			return False

		return self._config[CONF_NUMBER_OF_PG_OUTPUTS] > 0

	def _login_error(self) -> None:
		from .event import JablotronEventEntity

		for control in self.entities[EntityType.EVENT_LOGIN].values():
			if control.id in self.hass_entities:
				entity = self.hass_entities[control.id]
				assert isinstance(entity, JablotronEventEntity)
				entity.trigger_event(EventLoginType.WRONG_CODE)

		self._hass.bus.fire(EVENT_WRONG_CODE)

	def _set_available(self) -> None:
		self.last_update_success = True
		self._update_all_hass_entities()

	def _set_unavailable(self) -> None:
		self.last_update_success = False
		self._update_all_hass_entities()

	def _read_packets(self) -> None:
		if self._stream_stop_event.is_set():
			return
		try:
			stream = self._open_read_stream()
		except OSError as ex:
			LOGGER.warning("Initial read stream open failed: %s", ex)
			stream = None
		last_restarted_at_hour = datetime.datetime.now().hour
		consecutive_errors = 0

		while not self._stream_stop_event.is_set():

			try:

				if stream is None:
					stream = self._open_read_stream()

				while True:

					actual_hour = datetime.datetime.now().hour
					if last_restarted_at_hour != actual_hour:
						stream.close()
						stream = self._open_read_stream()
						last_restarted_at_hour = actual_hour

					self._stream_data_updating_event.clear()

					raw_packet = stream.read(STREAM_PACKET_SIZE)

					self._stream_data_updating_event.set()

					if raw_packet is None:
						break

					if not raw_packet:
						self._login_failed.set()
						self._set_unavailable()
						try:
							stream.close()
						except Exception:
							pass
						stream = None
						break

					if not self.last_update_success:
						self._set_available()

					packets = self.get_packets_from_packet(raw_packet)

					for packet in packets:
						self._log_incoming_packet(packet)

						if self._is_sections_states_packet(packet):
							in_service_mode = self.in_service_mode

							self._parse_sections_states_packet(packet)

							if in_service_mode != self.in_service_mode:
								self._update_all_hass_entities()

						elif self._is_pg_outputs_states_packet(packet):
							self._parse_pg_outputs_states_packet(packet)

						elif self._is_devices_states_packet(packet):
							self._parse_devices_states_packet(packet)

						elif self._is_device_state_packet(packet):
							self._parse_device_state_packet(packet)

						elif self._is_device_info_packet(packet):
							if self._is_requested_device_info_packet(packet):
								self._stream_diagnostics_event.set()

							self._parse_device_info_packet(packet)

						elif self._is_device_status_packet(packet):
							self._parse_device_status_packet(packet)

						elif self._is_login_error_packet(packet):
							self._login_failed.set()
							self._last_authorized_user_or_device = None
							self._login_error()

					break

				consecutive_errors = 0
				self._stream_stop_event.wait(0.5)

			except Exception as ex:
				if consecutive_errors == 0:
					LOGGER.exception("Read error: %s", ex)
				else:
					LOGGER.debug("Read error: %s", ex)

				self._login_failed.set()
				self._set_unavailable()

				if stream is not None:
					try:
						stream.close()
					except OSError:
						pass
					stream = None

				self._redetect_serial_port()

				consecutive_errors += 1
				self._stream_stop_event.wait(min(STREAM_REOPEN_DELAY * consecutive_errors, STREAM_REOPEN_MAX_DELAY))

		if stream is not None:
			try:
				stream.close()
			except OSError:
				pass

	def _keepalive(self):
		last_keepalive_at: float | None = None
		last_devices_update = None

		while not self._stream_stop_event.is_set():
			if not self._stream_data_updating_event.wait(0.5):
				if self._stream_stop_event.is_set():
					break
				try:
					now = time.monotonic()
					keepalive_due = last_keepalive_at is None or now - last_keepalive_at >= KEEPALIVE_INTERVAL

					if keepalive_due and self._is_alarm_active():
						# Don't log in during an alarm, postpone to the next interval
						last_keepalive_at = now
						keepalive_due = False

					if keepalive_due:
						if not self._send_keepalive():
							continue

						last_keepalive_at = now

						# Check some devices once an hour (and on the start too)
						actual_time = datetime.datetime.now()
						if (
							last_devices_update is None
							or (actual_time - last_devices_update).total_seconds() > 3600
						):
							self._force_devices_status_update()
							self._force_devices_info_update()

							last_devices_update = actual_time
					else:
						self._send_packet(self.create_packet_command(COMMAND_HEARTBEAT))

				except Exception as ex:
					LOGGER.exception("Write error: %s", ex)
					self._set_unavailable()
					self._redetect_serial_port()
			else:
				self._stream_stop_event.wait(1)

	def _send_keepalive(self) -> bool:
		if not self._authorisation_lock.acquire(blocking=False):
			return False
		try:
			if self._stream_stop_event.is_set():
				return False
			packets = self.create_packets_keepalive(self._config[CONF_PASSWORD])
			if self._authorisation_restore_pending:
				packets.insert(0, self.create_packet_ui_control(UI_CONTROL_AUTHORISATION_END))
			self._send_packets(packets)
			self._authorisation_restore_pending = False
			return True
		finally:
			self._authorisation_lock.release()

	def _send_packets(self, batch: List[bytes]) -> None:
		batch_packet = b""
		for packet in batch:
			self._log_outcoming_packet(packet)

			if len(batch_packet) + len(packet) > STREAM_PACKET_SIZE:
				self._send_packet_by_stream(batch_packet)
				batch_packet = b""

			batch_packet += packet

		if batch_packet != b"":
			self._send_packet_by_stream(batch_packet)

	def _send_packet(self, packet: bytes) -> None:
		self._log_outcoming_packet(packet)
		self._send_packet_by_stream(packet)

	def _send_packet_by_stream(self, packet: bytes) -> None:
		if self._stream_stop_event.is_set():
			return
		stream = self._open_write_stream()

		try:
			stream.write(packet)
		except BaseException:
			stream.close()
			raise

		if self._main_thread == threading.current_thread():
			@core.callback
			def callback(_: datetime.datetime) -> None:
				stream.close()

			async_call_later(self._hass, 0.1, core.HassJob(callback))
		else:
			self._stream_stop_event.wait(0.1)
			stream.close()

	def _open_write_stream(self) -> BinaryIO:
		if self._serial_port is None:
			raise SerialPortNotDetected

		return open_serial_port(self._serial_port, "wb")

	def _open_read_stream(self, stop_event: threading.Event | None = None) -> JablotronReadStream:
		if self._serial_port is None:
			raise SerialPortNotDetected

		return JablotronReadStream(self._serial_port, self._stream_stop_event, stop_event or self._stream_stop_event)

	def _redetect_serial_port(self) -> None:
		"""Re-run autodetection if the configured port is AUTODETECT_SERIAL_PORT.

		Useful to recover when the operating system reassigns /dev/hidraw* after
		a USB reset or when the device disappears and reappears under a different
		path.
		"""
		if self._config[CONF_SERIAL_PORT] != AUTODETECT_SERIAL_PORT:
			return

		detected_serial_port = Jablotron.detect_serial_port()
		if detected_serial_port is None or detected_serial_port == self._serial_port:
			return

		LOGGER.warning(
			"Serial port changed from %s to %s",
			self._serial_port,
			detected_serial_port,
		)
		self._serial_port = detected_serial_port

	def _is_alarm_active(self) -> bool:
		for section_alarm_id in self.entities[EntityType.ALARM_CONTROL_PANEL]:
			if (
				self.entities_states[section_alarm_id] == AlarmControlPanelState.TRIGGERED
				or self.entities_states[section_alarm_id] == AlarmControlPanelState.PENDING
			):
				return True

		return False

	def _get_device_type(self, number: int) -> DeviceType:
		if number == DeviceNumber.CENTRAL_UNIT.value:
			return DeviceType.CENTRAL_UNIT

		return DeviceType(self._config[CONF_DEVICES][number - 1])

	def _get_device_name(self, number: int) -> str:
		return self._get_device_type(number).get_name()

	def _is_device_ignored(self, number: int) -> bool:
		device_type = self._get_device_type(number)

		return device_type in (
			DeviceType.OTHER,
			DeviceType.EMPTY,
		)

	def is_wireless_device(self, number: int) -> bool:
		device_id = self._get_device_id(number)

		if device_id not in self._devices_data:
			return False

		return self._devices_data[device_id][DeviceData.CONNECTION] == DeviceConnection.WIRELESS

	def is_device_with_battery(self, number: int) -> bool:
		if number == DeviceNumber.CENTRAL_UNIT.value:
			return self.is_central_unit_with_battery()

		device_id = self._get_device_id(number)

		if device_id not in self._devices_data:
			return False

		return self._devices_data[device_id][DeviceData.BATTERY] is True

	def get_device_section(self, number: int) -> int | None:
		device_id = self._get_device_id(number)

		if device_id not in self._devices_data:
			return None

		return self._devices_data[device_id].get(DeviceData.SECTION)

	def is_central_unit_with_battery(self) -> bool:
		return self._central_unit_data[CentralUnitData.BATTERY]

	def get_central_unit_buses(self) -> List[int]:
		return self._central_unit_data[CentralUnitData.BUSES]

	def _is_device_with_state(self, number: int) -> bool:
		return self._is_device_type_with_state(self._get_device_type(number))

	@staticmethod
	def _is_device_type_with_state(device_type: DeviceType) -> bool:
		return device_type not in (
			DeviceType.KEYPAD,
			DeviceType.SIREN_OUTDOOR,
			DeviceType.ELECTRICITY_METER_WITH_PULSE_OUTPUT,
			DeviceType.RADIO_MODULE,
		)

	def _parse_sections_states_packet(self, packet: bytes) -> None:
		sections_states = self._convert_sections_states_packet_to_sections_states(packet)

		for section, section_state in sections_states.items():
			if section_state.state == SectionPrimaryState.SERVICE:
				# Service is for all sections - we can check only the first
				self.in_service_mode = True
				return

			if self._create_section(section, section_state):
				self._send_signal_entities_added()

			self._update_entity_state(
				self._get_section_alarm_id(section),
				self._convert_jablotron_section_state_to_alarm_state(section_state, self.partially_arming_mode()),
				store_state=False,
			)
			self._update_entity_state(
				self._get_section_problem_sensor_id(section),
				self._convert_jablotron_section_state_to_problem_sensor_state(section_state),
				store_state=False,
			)

			section_fire_sensor_id = self._get_section_fire_sensor_id(section)
			if section_fire_sensor_id in self.entities[EntityType.FIRE]:
				self._update_entity_state(
					section_fire_sensor_id,
					self._convert_jablotron_section_state_to_fire_sensor_state(section_state),
					store_state=False,
				)

		# No service mode found
		self.in_service_mode = False

	def _parse_device_status_packet(self, packet: bytes) -> None:
		device_number = self._parse_device_number_from_device_status_packet(packet)

		if device_number == self._get_central_unit_power_supply_device_number():
			self._parse_central_unit_power_supply_status_packet(packet)
			return

		if device_number == self._get_central_unit_gsm_device_number():
			self._parse_central_unit_gsm_status_packet(packet)
			return

		if device_number == self._get_central_unit_lan_connection_device_number():
			self._parse_central_unit_lan_connection_status_packet(packet)
			return

		device_connection = self._parse_device_connection_type_from_device_status_packet(packet)

		if device_connection == DeviceConnection.WIRELESS:
			self._parse_wireless_device_status_packet(packet)

	def _parse_central_unit_power_supply_status_packet(self, packet: bytes) -> None:
		self._parse_central_unit_info_packet(packet[4:], packet)

	def _parse_central_unit_gsm_status_packet(self, packet: bytes) -> None:
		if packet[4:5] not in (b"\xa4", b"\xd5"):
			self._log_error_with_packet("Unknown status packet of GSM", packet)
			return

		signal_strength_sensor_id = self._get_gsm_signal_strength_sensor_id()
		signal_strength = self.bytes_to_int(packet[5:6])

		self._update_entity_state(signal_strength_sensor_id, signal_strength)

	def _parse_central_unit_lan_connection_status_packet(self, packet: bytes) -> None:
		if len(packet) < 10:
			return

		self._parse_lan_connection_ip_packet(packet[6:10])

	def _parse_lan_connection_ip_packet(self, packet: bytes) -> None:
		lan_connection_ip_id = self._get_lan_connection_ip_id()

		ip_parts = []
		for packet_position in range(0, 4):
			ip_parts.append(f"{self.bytes_to_int(packet[packet_position:(packet_position + 1)]):d}")

		lan_ip = ".".join(ip_parts)

		self._add_lan_connection_ip()
		self._update_entity_state(lan_connection_ip_id, lan_ip)

	def _parse_wireless_device_status_packet(self, packet: bytes) -> None:
		device_number = self._parse_device_number_from_device_status_packet(packet)
		device_id = self._get_device_id(device_number)

		signal_strength = self._parse_device_signal_strength_from_device_status_packet(packet)
		signal_strength_sensor_id = self._get_device_signal_strength_sensor_id(device_number)

		self._update_entity_state(signal_strength_sensor_id, signal_strength)
		self._devices_data[device_id][DeviceData.SIGNAL_STRENGTH] = signal_strength

		battery_state = self._parse_device_battery_level_from_device_status_packet(packet)

		if battery_state is not None:
			self._devices_data[device_id][DeviceData.BATTERY] = True
			self._devices_data[device_id][DeviceData.BATTERY_LEVEL] = battery_state.level

			battery_problem_sensor_id = self._get_device_battery_problem_sensor_id(device_number)
			battery_level_sensor_id = self._get_device_battery_level_sensor_id(device_number)

			self._update_entity_state(battery_problem_sensor_id, STATE_OFF if battery_state.ok else STATE_ON)

			self._update_entity_state(battery_level_sensor_id, battery_state.level)
			self._device_hass_devices[device_id].battery_level = battery_state.level

		self._store_devices_data()

	def _parse_device_state_packet(self, packet: bytes) -> None:
		device_number = self._parse_device_number_from_device_state_packet(packet)
		device_state = self._convert_jablotron_device_state_to_state(packet, device_number)

		if device_number == DeviceNumber.CENTRAL_UNIT.value:
			is_fault = self._process_possible_fault_in_device_state_packet(device_number, device_state, packet)

			if is_fault:
				# Nothing - already processed
				pass
			else:
				self._log_debug_with_packet("State packet of central unit", packet)

			return

		if device_number in (DeviceNumber.MOBILE_APPLICATION.value, DeviceNumber.USB.value):
			self._set_last_authorized_user_or_device_from_device_state_packet(packet, device_number)
			return

		if device_number == self._get_central_unit_lan_connection_device_number():
			self._parse_lan_connection_device_state_packet(packet)
			return

		if device_number == self._get_central_unit_gsm_device_number():
			self._parse_gsm_device_state_packet(packet)
			return

		if device_number > self._config[CONF_NUMBER_OF_DEVICES]:
			if device_number >= SYSTEM_DEVICE_NUMBER_RESERVED_MIN:
				self._log_debug_with_packet("State packet of system device", packet)
			else:
				self._log_error_with_packet("State packet of unknown device", packet)
			return

		device_type = self._get_device_type(device_number)

		if device_type in (DeviceType.KEYPAD, DeviceType.KEYPAD_WITH_DOOR_OPENING_DETECTOR):
			self._set_last_authorized_user_or_device_from_device_state_packet(packet, device_number)
			return

		if self._is_device_ignored(device_number):
			self._log_debug_with_packet("State packet of {}".format(device_type.get_name().lower()), packet)
			return

		if device_state is None:
			self._log_error_with_packet("Unknown state packet", packet)
			return

		is_heartbeat = self._is_heartbeat_device_state_packet(packet)

		if not is_heartbeat:
			is_fault = self._process_possible_fault_in_device_state_packet(device_number, device_state, packet)

			if is_fault:
				# Nothing - already processed
				pass
			elif self._is_device_with_state(device_number):
				self._update_entity_state(
					self._get_device_state_sensor_id(device_number),
					device_state,
					store_state=False,
				)
			else:
				# Ignore - probably heartbeat
				pass

		if self.is_wireless_device(device_number):
			device_signal_strength = self.bytes_to_int(packet[10:11]) * SIGNAL_STRENGTH_STEP
			self._update_entity_state(
				self._get_device_signal_strength_sensor_id(device_number),
				device_signal_strength,
			)

	def _process_possible_fault_in_device_state_packet(self, device_number: int, device_state: str | None, packet: bytes) -> bool:
		fault = self._parse_device_fault_from_device_state_packet(packet)
		if fault is None:
			return False

		if fault == DeviceFault.BATTERY and not self.is_device_with_battery(device_number):
			# It's active state when device does not have battery
			return False

		if self._is_impulse_device_state_packet(packet, device_number):
			# One-shot event without a following "off" - it's not a start of a fault
			self._log_debug_with_packet("Impulse fault packet", packet)
			return True

		if fault == DeviceFault.BATTERY:
			self._update_entity_state(
				self._get_device_battery_problem_sensor_id(device_number),
				device_state,
			)
			return True

		if device_number == DeviceNumber.CENTRAL_UNIT.value:
			# Central unit does not have problem sensor
			return False

		self._update_entity_state(
			self._get_device_problem_sensor_id(device_number),
			device_state,
		)

		return True

	def _parse_device_info_packet(self, packet: bytes) -> None:
		lan_connection_number = self._get_central_unit_lan_connection_device_number()
		gsm_device_number = self._get_central_unit_gsm_device_number()

		device_number = self._parse_device_number_from_device_info_packet(packet)

		if device_number in (lan_connection_number, gsm_device_number):
			pass
		elif device_number > self._config[CONF_NUMBER_OF_DEVICES]:
			if device_number >= SYSTEM_DEVICE_NUMBER_RESERVED_MIN:
				self._log_debug_with_packet("Info packet of system device", packet)
			else:
				self._log_error_with_packet("Info packet of unknown device", packet)
			return

		subpackets = self._parse_device_info_subpackets_from_device_info_packet(packet)
		identification: Dict[DeviceData, str] = {}

		for subpacket in subpackets:
			subpacket_type = subpacket[0:1]

			if subpacket_type == DEVICE_INFO_SUBPACKET_IDENTIFICATION:
				if (
					1 <= device_number <= self._config[CONF_NUMBER_OF_DEVICES]
					and device_number not in (lan_connection_number, gsm_device_number)
					and not self._is_device_ignored(device_number)
				):
					identification.update(self._parse_device_identification_subpacket(subpacket, packet))
				continue

			if subpacket_type not in DEVICE_INFO_KNOWN_SUBPACKETS:
				if subpacket_type not in DEVICE_INFO_UNKNOWN_SUBPACKETS:
					self._log_error_with_packet(
						"Unknown info subpacket type {}".format(self.format_packet_to_string(subpacket_type)),
						packet,
					)
				continue

			if subpacket_type == DEVICE_INFO_SUBPACKET_WIRELESS:
				self._update_entity_state(
					self._get_device_signal_strength_sensor_id(device_number),
					self._parse_device_signal_strength_from_device_info_subpacket(subpacket),
				)
				continue

			info_subpacket = subpacket[2:]

			if device_number == DeviceNumber.CENTRAL_UNIT.value:
				self._parse_central_unit_info_packet(info_subpacket, packet)
			elif device_number == lan_connection_number:
				self._parse_lan_connection_info_packet(info_subpacket, packet)
			elif device_number == gsm_device_number:
				self._parse_gsm_info_packet(info_subpacket, packet)
			elif not self._is_device_ignored(device_number):
				device_type = self._get_device_type(device_number)

				device_battery_state = self._parse_device_battery_level_from_device_info_packet(info_subpacket, packet)
				if device_battery_state is not None:
					if not self.is_device_with_battery(device_number):
						self._add_battery_to_device(device_number, device_battery_state)

					self._update_entity_state(
						self._get_device_battery_problem_sensor_id(device_number),
						STATE_OFF if device_battery_state.ok else STATE_ON,
					)

					self._update_entity_state(
						self._get_device_battery_level_sensor_id(device_number),
						device_battery_state.level,
					)

					if device_type in (DeviceType.SIREN_OUTDOOR, DeviceType.SIREN_INDOOR):
						self._parse_device_siren_info_packet(info_subpacket, device_number, packet)

				if device_type in (DeviceType.THERMOMETER, DeviceType.THERMOSTAT):
					self._parse_device_input_value_info_packet(info_subpacket, device_number, packet)
				elif device_type == DeviceType.SMOKE_DETECTOR:
					self._parse_device_smoke_detector_info_packet(info_subpacket, device_number, packet)
				elif device_type == DeviceType.ELECTRICITY_METER_WITH_PULSE_OUTPUT:
					self._parse_device_electricity_meter_with_pulse_info_packet(info_subpacket, device_number, packet)
				elif device_type == DeviceType.RADIO_MODULE:
					self._log_debug_with_packet("Info packet of radio module", packet)

		if identification:
			self._hass.loop.call_soon_threadsafe(self._apply_device_identification, device_number, identification, packet)

	def _apply_device_identification(self, device_number: int, identification: Mapping[DeviceData, str], packet: bytes) -> None:
		if (
			self._stream_stop_event.is_set()
			or not 1 <= device_number <= self._config[CONF_NUMBER_OF_DEVICES]
			or self._is_device_ignored(device_number)
		):
			return

		device_id = self._get_device_id(device_number)
		data = self._devices_data.get(device_id)
		if data is None:
			self._log_error_with_packet("Identification of undiscovered device", packet)
			return

		changes = {field: value for field, value in identification.items() if data.get(field) != value}
		if not changes:
			return

		data.update(changes)
		self._store_devices_data()
		hass_device = self._device_hass_devices.get(device_id)
		if hass_device is None:
			return

		hass_device.model = data.get(DeviceData.MODEL)
		hass_device.hardware_version = data.get(DeviceData.HARDWARE_VERSION)
		hass_device.firmware_version = data.get(DeviceData.FIRMWARE_VERSION)
		for entity in self.hass_entities.values():
			if entity.control.hass_device is hass_device:
				entity._update_device_info()

		registry = dr.async_get(self._hass)
		device_entry = registry.async_get_device_by_identifier((DOMAIN, device_id), self._config_entry_id)
		if device_entry is not None:
			registry.async_update_device(
				device_entry.id,
				model=hass_device.model if hass_device.model is not None else UNDEFINED,
				hw_version=hass_device.hardware_version if hass_device.hardware_version is not None else UNDEFINED,
				sw_version=hass_device.firmware_version if hass_device.firmware_version is not None else UNDEFINED,
			)

	def _parse_device_input_value_info_packet(self, info_subpacket: bytes, device_number: int, packet: bytes) -> None:
		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		for info_packet in info_packets:
			if info_packet.type == DeviceInfoType.INPUT_VALUE:
				self._parse_device_input_value(info_packet, device_number, packet)
			elif info_packet.type == DeviceInfoType.INPUT_EXTENDED:
				# Ignore
				pass
			else:
				self._log_error_with_packet(
					"Unexpected info packet {}".format(Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)

	def _parse_device_smoke_detector_info_packet(self, info_subpacket: bytes, device_number: int, packet: bytes) -> None:
		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		for info_packet in info_packets:
			if info_packet.type == DeviceInfoType.SMOKE:
				temperature = float(Jablotron.bytes_to_int(info_packet.packet[1:2]))
				# The limit is only an estimate
				if temperature > 100:
					temperature = temperature - 128

				self._update_entity_state(
					self._get_device_temperature_sensor_id(device_number),
					temperature,
				)
			elif info_packet.type == DeviceInfoType.INPUT_VALUE:
				self._parse_device_input_value(info_packet, device_number, packet)
			elif info_packet.type == DeviceInfoType.INPUT_EXTENDED:
				# Ignore
				pass
			else:
				self._log_error_with_packet(
					"Unexpected info packet {} of smoke detector".format(Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)

	def _parse_device_input_value(self, info_packet: ParsedDeviceInfoPacket, device_number: int, packet: bytes) -> None:
		input_type = info_packet.packet[2:3]

		# Temperature
		if input_type == b"\x00":
			modifier = Jablotron.bytes_to_int(info_packet.packet[4:5])

			if modifier >= 128:
				modifier -= 256

			temperature = round((Jablotron.bytes_to_int(info_packet.packet[3:4]) + (256 * modifier)) / 10, 1)

			self._update_entity_state(
				self._get_device_temperature_sensor_id(device_number),
				temperature,
			)
		else:
			self._log_error_with_packet(
				"Unknown input type {} of value info packet {}".format(Jablotron.format_packet_to_string(input_type), Jablotron.format_packet_to_string(info_packet.packet)),
				packet,
			)

	def _parse_device_siren_info_packet(self, info_subpacket: bytes, device_number: int, packet: bytes) -> None:
		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		for info_packet in info_packets:
			if info_packet.type not in (DeviceInfoType.POWER, DeviceInfoType.POWER_PRECISE):
				self._log_error_with_packet(
					"Unexpected info packet {} of siren".format(Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)
				continue

			channel = info_packet.packet[1:2]
			value_packet = (
				info_packet.packet[2:4]
				if info_packet.type == DeviceInfoType.POWER_PRECISE
				else info_packet.packet[2:3]
			)

			if channel == b"\x00":
				self._update_entity_state(
					self._get_device_battery_standby_voltage_sensor_id(device_number),
					self.bytes_to_float(value_packet),
				)
			elif channel == b"\x01":
				self._update_entity_state(
					self._get_device_battery_load_voltage_sensor_id(device_number),
					self.bytes_to_float(value_packet),
				)
			else:
				self._log_error_with_packet(
					"Unknown channel {} of power info packet {} of siren".format(Jablotron.format_packet_to_string(channel), Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)

	def _parse_device_electricity_meter_with_pulse_info_packet(self, info_subpacket: bytes, device_number: int, packet: bytes) -> None:
		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		pulse_number = 0
		for info_packet in info_packets:
			if info_packet.type == DeviceInfoType.POWER_PRECISE:
				# We know the packet but don't know its content
				continue

			if info_packet.type != DeviceInfoType.PULSE:
				self._log_error_with_packet(
					"Unexpected info packet {} of electricity meter with pulse".format(Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)
				continue

			if info_packet.packet[1:2] != EMPTY_PACKET:
				pulses = self.bytes_to_int(info_packet.packet[1:3])

				# We have to add it dynamically
				self._add_pulse_to_electricity_meter(device_number, pulse_number)
				self._update_entity_state(
					self._get_device_pulse_sensor_id(device_number, pulse_number),
					pulses,
				)

			# We parse only first two pulse packet
			pulse_number += 1
			if pulse_number > 1:
				break

	def _parse_central_unit_info_packet(self, info_subpacket: bytes, packet: bytes) -> None:
		power_supply_and_battery_binary = Jablotron._bytes_to_binary(info_subpacket[0:1])

		self._update_entity_state(
			self._get_device_power_supply_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
			STATE_ON if power_supply_and_battery_binary[1:2] == "1" else STATE_OFF,
		)

		battery_state = self._parse_device_battery_level_from_device_info_packet(info_subpacket, packet)
		if battery_state is not None:
			if not self._central_unit_data[CentralUnitData.BATTERY]:
				self._add_battery_to_central_unit(battery_state)

			self._update_entity_state(
				self._get_device_battery_problem_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
				STATE_OFF if battery_state.ok else STATE_ON,
			)
			self._update_entity_state(
				self._get_device_battery_level_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
				battery_state.level,
			)

		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		for info_packet in info_packets:
			if info_packet.type != DeviceInfoType.POWER:
				self._log_error_with_packet("Unexpected info packet {} of central unit".format(Jablotron.format_packet_to_string(info_packet.packet)), packet)
				continue

			channel = info_packet.packet[1:2]

			if channel == b"\x00":
				self._update_entity_state(
					self._get_device_battery_load_voltage_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
					self.bytes_to_float(info_packet.packet[2:3]),
				)
			elif channel == b"\x10":
				self._update_entity_state(
					self._get_device_battery_standby_voltage_sensor_id(DeviceNumber.CENTRAL_UNIT.value),
					self.bytes_to_float(info_packet.packet[2:3]),
				)
			elif channel == b"\x11":
				# Battery in test
				pass
			elif channel in (b"\x01", b"\x02", b"\x03"):
				bus_number = self.bytes_to_int(channel)

				self._add_bus_to_central_unit(bus_number)

				self._update_entity_state(
					self._get_central_unit_bus_voltage_sensor_id(bus_number),
					self.bytes_to_float(info_packet.packet[2:3]),
				)
				self._update_entity_state(
					self._get_central_unit_bus_devices_loss_sensor_id(bus_number),
					self.bytes_to_int(info_packet.packet[3:4]),
				)
			else:
				self._log_error_with_packet(
					"Unknown channel {} of power info packet {} of central unit".format(Jablotron.format_packet_to_string(channel), Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)

	def _parse_lan_connection_info_packet(self, info_subpacket: bytes, packet: bytes) -> None:
		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		for info_packet in info_packets:
			if info_packet.type != DeviceInfoType.LAN:
				self._log_error_with_packet(
					"Unexpected info packet {} of LAN connection".format(Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)
				continue

			state_binary = Jablotron._bytes_to_binary(info_packet.packet[1:2])

			lan_ok = state_binary[0:1] == "1"
			connection_ok = state_binary[3:4] == "1" or state_binary[6:7] == "1"

			self._update_entity_state(
				self._get_lan_connection_id(),
				STATE_ON if lan_ok and connection_ok else STATE_OFF,
			)

			self._parse_lan_connection_ip_packet(info_packet.packet[2:6])

	def _parse_gsm_info_packet(self, info_subpacket: bytes, packet: bytes) -> None:
		info_packets = self._parse_device_info_packets_from_device_info_subpacket(info_subpacket, packet)

		for info_packet in info_packets:
			if info_packet.type not in (DeviceInfoType.GSM, DeviceInfoType.GSM_OTHER):
				self._log_error_with_packet(
					"Unexpected info packet {} of GSM".format(Jablotron.format_packet_to_string(info_packet.packet)),
					packet,
				)

				continue

			state_binary = Jablotron._bytes_to_binary(info_packet.packet[5:6])

			self._update_entity_state(
				self._get_gsm_signal_sensor_id(),
				STATE_ON if state_binary[7:8] == "1" else STATE_OFF,
			)

			self._update_entity_state(
				self._get_gsm_signal_strength_sensor_id(),
				float(Jablotron.bytes_to_int(info_packet.packet[1:2])),
			)

	def _parse_lan_connection_device_state_packet(self, packet: bytes) -> None:
		lan_connection_device_number = self._get_central_unit_lan_connection_device_number()
		assert lan_connection_device_number is not None

		device_state = self._convert_jablotron_device_state_to_state(packet, lan_connection_device_number)

		if device_state is None:
			self._log_error_with_packet("Unknown state packet of LAN connection", packet)
			return

		self._update_entity_state(
			self._get_lan_connection_id(),
			STATE_ON if device_state == STATE_OFF else STATE_OFF,
		)

	def _parse_gsm_device_state_packet(self, packet: bytes) -> None:
		gsm_device_number = self._get_central_unit_gsm_device_number()
		assert gsm_device_number is not None

		device_state = self._convert_jablotron_device_state_to_state(packet, gsm_device_number)

		if device_state is None:
			self._log_error_with_packet("Unknown state packet of GSM", packet)
			return

		self._update_entity_state(
			self._get_gsm_signal_sensor_id(),
			STATE_ON if device_state == STATE_OFF else STATE_OFF,
		)

	def _parse_devices_states_packet(self, packet: bytes) -> None:
		states_start = 2
		states_end = states_start + self.bytes_to_int(packet[1:2])

		# We need to ignore first packet
		states = self._bytes_to_reverse_binary(packet[(states_start + 1):states_end])

		for device_number in self._get_not_ignored_devices():
			device_state = STATE_ON if states[device_number:(device_number + 1)] == "1" else STATE_OFF
			self._update_entity_state(
				self._get_device_state_sensor_id(device_number),
				device_state,
				store_state=False,
			)

	def _parse_pg_outputs_states_packet(self, packet: bytes) -> None:
		if not self._has_pg_outputs():
			return

		states_start = 2
		states_end = states_start + self.bytes_to_int(packet[1:2])
		if (
			len(packet) < states_end
			or (states_end - states_start) * 8 < self._config[CONF_NUMBER_OF_PG_OUTPUTS]
		):
			self._log_error_with_packet("Incomplete PG outputs states packet", packet)
			return

		states = self._bytes_to_reverse_binary(packet[states_start:states_end])

		for index in range(0, self._config[CONF_NUMBER_OF_PG_OUTPUTS]):
			pg_output_number = index + 1
			pg_output_state = STATE_ON if states[index:(index + 1)] == "1" else STATE_OFF

			self._update_entity_state(
				self._get_pg_output_id(pg_output_number),
				pg_output_state,
			)

	def _get_central_unit_power_supply_device_number(self) -> int | None:
		if self._is_central_unit_101_or_similar():
			return 124

		return None

	def _get_central_unit_lan_connection_device_number(self) -> int | None:
		if self._is_central_unit_101_or_similar():
			return 125

		if self._is_central_unit_103_or_similar():
			return 233

		return None

	def _get_central_unit_gsm_device_number(self) -> int | None:
		if self._is_central_unit_101_or_similar():
			return 127

		if self._is_central_unit_103_or_similar():
			return 234

		return None

	def _is_central_unit_101_or_similar(self) -> bool:
		return self.central_unit().model in ("JA-101K", "JA-101K-LAN", "JA-106K-3G", "JA-14K")

	def _is_central_unit_103_or_similar(self) -> bool:
		return self.central_unit().model in ("JA-103K", "JA-103KRY", "JA-107K")

	def _get_not_ignored_devices(self) -> List[int]:
		not_ignored_devices = []

		for number in range(1, self._config[CONF_NUMBER_OF_DEVICES] + 1):
			if not self._is_device_ignored(number):
				not_ignored_devices.append(number)

		return not_ignored_devices

	def _set_entity_initial_state(self, entity_id: str, initial_state: StateType | AlarmControlPanelState) -> None:
		if entity_id in self.entities_states:
			# Loaded from stored data
			return

		self._update_entity_state(entity_id, initial_state, store_state=False)

	def _update_entity_state(self, entity_id: str, state: StateType | AlarmControlPanelState, store_state: bool = True) -> None:
		if entity_id in self.hass_entities:
			self._hass.loop.call_soon_threadsafe(self._apply_entity_state, entity_id, state, store_state)
		else:
			self._apply_entity_state(entity_id, state, store_state)

	def _apply_entity_state(self, entity_id: str, state: StateType | AlarmControlPanelState, store_state: bool) -> None:
		if store_state:
			self._store_state(entity_id, state)

		if entity_id in self.entities_states and state == self.entities_states[entity_id]:
			return

		if entity_id in self.hass_entities:
			self.hass_entities[entity_id].update_state(state)
		else:
			self.entities_states[entity_id] = state

	def _log_incoming_packet(self, packet: bytes) -> None:
		if self._should_be_incoming_packet_logged(packet):
			self._log_debug_with_packet("Incoming", packet)

	def _log_outcoming_packet(self, packet: bytes) -> None:
		if self._should_be_outcoming_packet_logged(packet):
			if packet[:1] == PACKET_UI_CONTROL and packet[2:3] == UI_CONTROL_AUTHORISATION_CODE:
				LOGGER.debug("Outcoming: authorisation code [redacted]")
			else:
				self._log_debug_with_packet("Outcoming", packet)

	def _should_be_incoming_packet_logged(self, packet: bytes) -> bool:
		if not self._options.get(CONF_ENABLE_DEBUGGING, DEFAULT_CONF_ENABLE_DEBUGGING):
			return False

		if self._options.get(CONF_LOG_ALL_INCOMING_PACKETS, False):
			return True

		if (
			self._options.get(CONF_LOG_SECTIONS_PACKETS, False)
			and self._is_sections_states_packet(packet)
		):
			return True

		if (
			self._options.get(CONF_LOG_PG_OUTPUTS_PACKETS, False)
			and self._is_pg_outputs_states_packet(packet)
		):
			return True

		if (
			self._options.get(CONF_LOG_DEVICES_PACKETS, False)
			and self._is_device_packet(packet)
		):
			return True

		return False

	def _should_be_outcoming_packet_logged(self, packet: bytes) -> bool:
		if not self._options.get(CONF_ENABLE_DEBUGGING, DEFAULT_CONF_ENABLE_DEBUGGING):
			return False

		if self._options.get(CONF_LOG_ALL_OUTCOMING_PACKETS, False):
			return True

		if (
			self._options.get(CONF_LOG_SECTIONS_PACKETS, False)
			and (
				self._is_section_modify_packet(packet)
				or self._is_get_sections_and_pg_outputs_states_packet(packet)
			)
		):
			return True

		if (
			self._options.get(CONF_LOG_PG_OUTPUTS_PACKETS, False)
			and (
				self._is_pg_output_toggle_packet(packet)
				or self._is_get_sections_and_pg_outputs_states_packet(packet)
			)
		):
			return True

		if (
			self._options.get(CONF_LOG_DEVICES_PACKETS, False)
			and (
				self._is_device_get_status_packet(packet)
				or self._is_device_get_diagnostics_packet(packet)
				or self._is_devices_get_sections_packet(packet)
			)
		):
			return True

		return False

	def _store_state(self, entity_id: str, state: StateType | AlarmControlPanelState) -> None:
		unique_id = self._get_unique_id()

		if unique_id not in self._stored_data:
			self._stored_data[unique_id] = {}

		if STORAGE_STATES_KEY not in self._stored_data[unique_id]:
			self._stored_data[unique_id][STORAGE_STATES_KEY] = {}

		if (
			entity_id in self._stored_data[unique_id][STORAGE_STATES_KEY]
			and self._stored_data[unique_id][STORAGE_STATES_KEY][entity_id] == state
		):
			return

		self._stored_data[unique_id][STORAGE_STATES_KEY][entity_id] = state
		self._store_data_to_store_threadsafe()

	def _remove_stored_entity_state(self, entity_id: str) -> None:
		unique_id = self._get_unique_id()

		if unique_id not in self._stored_data:
			return

		if STORAGE_STATES_KEY not in self._stored_data[unique_id]:
			return

		if entity_id not in self._stored_data[unique_id][STORAGE_STATES_KEY]:
			return

		del self._stored_data[unique_id][STORAGE_STATES_KEY][entity_id]
		self._store_data_to_store_threadsafe()

	def _store_central_unit_data(self) -> None:
		unique_id = self._get_unique_id()

		if unique_id not in self._stored_data:
			self._stored_data[unique_id] = {}

		self._stored_data[unique_id][STORAGE_CENTRAL_UNIT_KEY] = self._central_unit_data
		self._store_data_to_store_threadsafe()

	def _store_devices_data(self) -> None:
		unique_id = self._get_unique_id()

		if unique_id not in self._stored_data:
			self._stored_data[unique_id] = {}

		self._stored_data[unique_id][STORAGE_DEVICES_KEY] = self._devices_data
		self._store_data_to_store_threadsafe()

	def _store_data_to_store_threadsafe(self):
		self._hass.loop.call_soon_threadsafe(
			lambda: self._store.async_delay_save(self._data_to_store)
		)

	def _create_device_hass_device(self, device_number: int) -> JablotronHassDevice:
		device_id = self._get_device_id(device_number)
		device_type = self._get_device_type(device_number)

		battery_level: int | None = None
		if self.is_device_with_battery(device_number):
			battery_level = self._devices_data[device_id][DeviceData.BATTERY_LEVEL]

		return JablotronHassDevice(
			"device_{}".format(device_number),
			device_type.get_name() + " (device {deviceNo})",
			device_type,
			{"deviceNo": f"{device_number:d}"},
			battery_level,
			model=self._devices_data[device_id].get(DeviceData.MODEL),
			hardware_version=self._devices_data[device_id].get(DeviceData.HARDWARE_VERSION),
			firmware_version=self._devices_data[device_id].get(DeviceData.FIRMWARE_VERSION),
		)

	def _add_lan_connection_ip(self) -> None:
		lan_connection_ip_id = self._get_lan_connection_ip_id()

		if lan_connection_ip_id in self.entities[EntityType.LAN_IP]:
			return

		self._central_unit_data[CentralUnitData.LAN_IP] = True
		self._store_central_unit_data()

		self._add_entity(
			None,
			EntityType.LAN_IP,
			lan_connection_ip_id,
		)

		self._send_signal_entities_added()

	def _add_bus_to_central_unit(self, bus_number: int) -> None:
		if bus_number in self._central_unit_data[CentralUnitData.BUSES]:
			return

		self._central_unit_data[CentralUnitData.BUSES].append(bus_number)
		self._store_central_unit_data()

		self._add_central_unit_bus_entities(bus_number)

		self._send_signal_entities_added()

	def _add_battery_to_central_unit(self, battery_state: JablotronBatteryState) -> None:
		self._central_unit_data[CentralUnitData.BATTERY] = True
		self._central_unit_data[CentralUnitData.BATTERY_LEVEL] = battery_state.level

		self._store_central_unit_data()

		self._add_battery_entities(DeviceNumber.CENTRAL_UNIT.value, battery_state)
		self._add_battery_voltage_entities(DeviceNumber.CENTRAL_UNIT.value)

		self._send_signal_entities_added()

	def _add_battery_to_device(self, device_number: int, battery_state: JablotronBatteryState) -> None:
		device_id = self._get_device_id(device_number)
		device_type = self._get_device_type(device_number)

		self._devices_data[device_id][DeviceData.BATTERY] = True
		self._devices_data[device_id][DeviceData.BATTERY_LEVEL] = battery_state.level
		self._store_devices_data()

		self._add_battery_entities(device_number, battery_state)

		if device_type in (DeviceType.SIREN_OUTDOOR, DeviceType.SIREN_INDOOR):
			self._add_battery_voltage_entities(device_number)

		self._send_signal_entities_added()

	def _add_battery_entities(self, device_number: int, battery_state: JablotronBatteryState) -> None:
		device_id = self._get_device_id(device_number)
		hass_device = None if device_number == DeviceNumber.CENTRAL_UNIT.value else self._device_hass_devices[device_id]

		self._add_entity(
			hass_device,
			EntityType.BATTERY_LEVEL,
			self._get_device_battery_level_sensor_id(device_number),
			battery_state.level,
		)

		self._add_entity(
			hass_device,
			EntityType.BATTERY_PROBLEM,
			self._get_device_battery_problem_sensor_id(device_number),
			STATE_OFF if battery_state.ok else STATE_ON,
		)

	def _add_battery_voltage_entities(self, device_number: int) -> None:
		device_id = self._get_device_id(device_number)
		hass_device = None if device_number == DeviceNumber.CENTRAL_UNIT.value else self._device_hass_devices[device_id]

		self._add_entity(
			hass_device,
			EntityType.BATTERY_STANDBY_VOLTAGE,
			self._get_device_battery_standby_voltage_sensor_id(device_number),
		)

		self._add_entity(
			hass_device,
			EntityType.BATTERY_LOAD_VOLTAGE,
			self._get_device_battery_load_voltage_sensor_id(device_number),
		)

	def _add_central_unit_bus_entities(self, bus_number: int) -> None:
		self._add_entity(
			None,
			EntityType.BUS_VOLTAGE,
			self._get_central_unit_bus_voltage_sensor_id(bus_number),
			None,
			self._get_central_unit_bus_voltage_sensor_name(bus_number),
		)

		self._add_entity(
			None,
			EntityType.BUS_DEVICES_CURRENT,
			self._get_central_unit_bus_devices_loss_sensor_id(bus_number),
			None,
			self._get_central_unit_bus_devices_loss_sensor_name(bus_number),
		)

	def _add_pulse_to_electricity_meter(self, device_number: int, pulse_number: int = 0) -> None:
		pulse_sensor_id = self._get_device_pulse_sensor_id(device_number, pulse_number)

		if pulse_sensor_id in self.entities[EntityType.PULSES]:
			# May be already added
			return

		device_id = self._get_device_id(device_number)
		hass_device = self._device_hass_devices[device_id]

		self._add_entity(
			hass_device,
			EntityType.PULSES,
			pulse_sensor_id,
		)

		self._send_signal_entities_added()

	def _add_entity(self, hass_device: JablotronHassDevice | None, entity_type: EntityType, entity_id: str, initial_state: StateType | AlarmControlPanelState = None, entity_name: str | None = None) -> None:
		if entity_id in self.entities[entity_type]:
			return

		control = JablotronControl(
			self.central_unit(),
			hass_device,
			entity_id,
			entity_name,
		)

		self.entities[entity_type][entity_id] = control

		self._set_entity_initial_state(entity_id, initial_state)

	async def _remove_entity(self, entity_type: EntityType | None, entity_id: str) -> None:
		for current_type in self.entities if entity_type is None else (entity_type,):
			self.entities[current_type].pop(entity_id, None)

		if entity_id in self.hass_entities:
			await self.hass_entities[entity_id].remove_from_hass()
			del self.hass_entities[entity_id]

		registry = async_get_entity_registry(self._hass)
		unique_id = "{}.{}.{}".format(DOMAIN, self.central_unit().unique_id, entity_id)
		for registry_entry in async_entries_for_config_entry(registry, self._config_entry_id):
			if registry_entry.platform == DOMAIN and registry_entry.unique_id == unique_id:
				registry.async_remove(registry_entry.entity_id)

		if entity_id in self.entities_states:
			del self.entities_states[entity_id]

		self._remove_stored_entity_state(entity_id)

	def _is_smoke_detector_in_section(self, section: int) -> bool:
		for device_id in self._devices_data:
			if self._devices_data[device_id][DeviceData.SECTION] == section:
				return True

		return False

	def _set_last_authorized_user_or_device_from_device_state_packet(self, packet: bytes, device_number: int) -> None:
		if device_number not in (DeviceNumber.MOBILE_APPLICATION.value, DeviceNumber.USB.value):
			if self._is_central_unit_103_or_similar():
				info_binary = self._bytes_to_binary(packet[4:5])
				if info_binary[5:6] == "0":
					# No autorization and no user
					self._last_authorized_user_or_device = "Device {}".format(device_number)
					return

		offset = 105 if self._is_central_unit_101_or_similar() else 45
		if device_number in (DeviceNumber.MOBILE_APPLICATION.value, DeviceNumber.USB.value):
			offset = offset - 1

		# Keypads encode user 0 at the fixed offset and increment by four for
		# each user. System devices use the same sequence shifted down by one.
		user_no = (self.bytes_to_int(packet[3:4]) - offset) // 4
		self._last_authorized_user_or_device = "User {}".format(user_no)
		LOGGER.debug("Authorized user: {}".format(user_no))

	@core.callback
	def _data_to_store(self) -> dict:
		return self._stored_data

	@staticmethod
	def _log_error_with_packet(description: str, packet: bytes) -> None:
		LOGGER.error("{}: {}".format(Jablotron._add_device_to_log_description(description, packet), Jablotron.format_packet_to_string(packet)))

	@staticmethod
	def _log_debug_with_packet(description: str, packet: bytes) -> None:
		LOGGER.debug("{}: {}".format(Jablotron._add_device_to_log_description(description, packet), Jablotron.format_packet_to_string(packet)))

	@staticmethod
	def _add_device_to_log_description(description: str, packet: bytes) -> str:
		device_number = Jablotron._parse_device_number_from_packet(packet)

		if device_number is None:
			return description

		return "{} (device {})".format(description, device_number)

	@staticmethod
	def _is_sections_states_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_SECTIONS_STATES

	@staticmethod
	def _is_section_modify_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_UI_CONTROL and packet[2:3] == UI_CONTROL_MODIFY_SECTION

	@staticmethod
	def _is_get_sections_and_pg_outputs_states_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_COMMAND and packet[2:3] == COMMAND_GET_SECTIONS_AND_PG_OUTPUTS_STATES

	@staticmethod
	def _is_login_error_packet(packet: bytes) -> bool:
		if (
			packet[:1] == PACKET_UI_CONTROL
			and packet[2:3] == b"\x1b"
			and packet[3:4] == b"\x03"
		):
			return True

		return False

	@staticmethod
	def _is_pg_outputs_states_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_PG_OUTPUTS_STATES

	@staticmethod
	def _is_pg_output_toggle_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_UI_CONTROL and packet[2:3] == UI_CONTROL_TOGGLE_PG_OUTPUT

	@staticmethod
	def _is_device_packet(packet: bytes) -> bool:
		return (
			Jablotron._is_devices_states_packet(packet)
			or Jablotron._is_devices_sections_packet(packet)
			or Jablotron._is_device_state_packet(packet)
			or Jablotron._is_device_info_packet(packet)
			or Jablotron._is_device_status_packet(packet)
		)

	@staticmethod
	def _is_devices_states_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_DEVICES_STATES

	@staticmethod
	def _is_devices_sections_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_DEVICES_SECTIONS

	@staticmethod
	def _is_devices_get_sections_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_GET_DEVICES_SECTIONS

	@staticmethod
	def _is_device_status_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_COMMAND and packet[2:3] == COMMAND_RESPONSE_DEVICE_STATUS

	@staticmethod
	def _is_device_get_status_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_COMMAND and packet[2:3] == COMMAND_GET_DEVICE_STATUS

	@staticmethod
	def _is_device_get_diagnostics_packet(packet: bytes) -> bool:
		return packet[:1] in (PACKET_DIAGNOSTICS, PACKET_DIAGNOSTICS_COMMAND)

	@staticmethod
	def _is_device_state_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_DEVICE_STATE

	@staticmethod
	def _is_device_info_packet(packet: bytes) -> bool:
		return packet[:1] == PACKET_DEVICE_INFO

	@staticmethod
	def _is_requested_device_info_packet(packet: bytes) -> bool:
		return Jablotron._is_device_info_packet(packet) and packet[3:4] == DEVICE_INFO_SUBPACKET_REQUESTED

	@staticmethod
	def _convert_sections_states_packet_to_sections_states(packet: bytes) -> Dict[int, JablotronSectionState]:
		section_states = {}

		for section in range(1, MAX_SECTIONS + 1):
			state_offset = section * 2
			state_packet = packet[state_offset:(state_offset + 2)]

			# Unused section
			if state_packet == b"\x07\x00":
				break

			section_states[section] = Jablotron._parse_jablotron_section_state(Jablotron._bytes_to_binary(state_packet[:1]) + Jablotron._bytes_to_binary(state_packet[1:]))

		return section_states

	@staticmethod
	def _parse_device_number_from_device_status_packet(packet: bytes) -> int:
		return Jablotron.bytes_to_int(packet[3:4])

	@staticmethod
	def _parse_device_connection_type_from_device_status_packet(packet: bytes) -> DeviceConnection:
		packet_length = Jablotron.bytes_to_int(packet[1:2])
		return DeviceConnection.WIRELESS if packet_length == 9 else DeviceConnection.WIRED

	@staticmethod
	def _parse_device_signal_strength_from_device_status_packet(packet: bytes) -> int | None:
		number = Jablotron.bytes_to_int(packet[9:10])
		return (number & 0x1f) * SIGNAL_STRENGTH_STEP

	@staticmethod
	def _parse_device_battery_level_from_device_status_packet(packet: bytes) -> JablotronBatteryState | None:
		try:
			return Jablotron._parse_device_battery_level_packet(packet[10:11])
		except InvalidBatteryLevel:
			Jablotron._log_debug_with_packet(
				"Unknown battery level packet of device {}".format(Jablotron._parse_device_number_from_device_status_packet(packet)),
				packet,
			)

			return None

	@staticmethod
	def _parse_device_number_from_device_state_packet(packet: bytes) -> int:
		packet_binary = Jablotron._bytes_to_binary(packet[4:6])
		return Jablotron.binary_to_int(packet_binary[2:10])

	@staticmethod
	def _parse_device_state_event(packet: bytes) -> DeviceStateEvent | None:
		event_value = Jablotron.bytes_to_int(packet[2:3]) & DEVICE_STATE_EVENT_MASK

		try:
			return DeviceStateEvent(event_value)
		except ValueError:
			return None

	@staticmethod
	def _parse_device_state_flags(packet: bytes) -> DeviceStateFlag:
		return DeviceStateFlag(Jablotron.bytes_to_int(packet[2:3]) & DEVICE_STATE_FLAGS_MASK)

	@staticmethod
	def _parse_device_fault_from_device_state_packet(packet: bytes) -> DeviceFault | None:
		event = Jablotron._parse_device_state_event(packet)
		if event is None:
			return None

		return {
			DeviceStateEvent.BATTERY_FAULT: DeviceFault.BATTERY,
			DeviceStateEvent.POWER_SUPPLY_FAULT: DeviceFault.POWER_SUPPLY,
			DeviceStateEvent.SABOTAGE: DeviceFault.SABOTAGE,
			DeviceStateEvent.FAULT: DeviceFault.UNKNOWN,
		}.get(event)

	@staticmethod
	def _is_heartbeat_device_state_packet(packet: bytes) -> bool:
		event_value = Jablotron.bytes_to_int(packet[2:3])
		return event_value == 0x33 or Jablotron._parse_device_state_event(packet) == DeviceStateEvent.HEARTBEAT

	@staticmethod
	def _parse_device_number_from_device_info_packet(packet: bytes) -> int:
		return Jablotron.bytes_to_int(packet[2:3])

	@staticmethod
	def _parse_device_number_from_packet(packet: bytes) -> int | None:
		if Jablotron._is_device_status_packet(packet):
			return Jablotron._parse_device_number_from_device_status_packet(packet)

		if Jablotron._is_device_info_packet(packet):
			return Jablotron._parse_device_number_from_device_info_packet(packet)

		if Jablotron._is_device_state_packet(packet):
			return Jablotron._parse_device_number_from_device_state_packet(packet)

		if Jablotron._is_device_get_status_packet(packet):
			return Jablotron.bytes_to_int(packet[3:4])

		if Jablotron._is_device_get_diagnostics_packet(packet):
			return Jablotron.bytes_to_int(packet[2:3])

		return None

	@staticmethod
	def _parse_device_info_subpackets_from_device_info_packet(packet: bytes) -> List[bytes]:
		return Jablotron.get_packets_from_packet(packet[3:])

	@staticmethod
	def _parse_device_identification_from_packet(packet: bytes) -> Dict[DeviceData, str]:
		identification: Dict[DeviceData, str] = {}
		for subpacket in Jablotron._parse_device_info_subpackets_from_device_info_packet(packet):
			if subpacket[:1] == DEVICE_INFO_SUBPACKET_IDENTIFICATION:
				identification.update(Jablotron._parse_device_identification_subpacket(subpacket, packet))
		return identification

	@staticmethod
	def _parse_device_identification_subpacket(subpacket: bytes, packet: bytes) -> Dict[DeviceData, str]:
		if len(subpacket) < 3 or len(subpacket) != subpacket[1] + 2:
			Jablotron._log_error_with_packet("Malformed device identification subpacket", packet)
			return {}

		field = DEVICE_IDENTIFICATION_FIELDS.get(subpacket[2])
		if field is None:
			return {}

		try:
			value = Jablotron.decode_info_packet_string(subpacket)
		except UnicodeDecodeError:
			Jablotron._log_error_with_packet("Invalid device identification text", packet)
			return {}

		if not value:
			return {}
		if not value.isprintable():
			Jablotron._log_error_with_packet("Invalid device identification text", packet)
			return {}
		return {field: value}

	@staticmethod
	def _parse_device_info_packets_from_device_info_subpacket(info_subpacket: bytes, packet: bytes) -> List[ParsedDeviceInfoPacket]:
		info_packets = []

		start = 2
		while start < len(info_subpacket):
			info_type_packet = info_subpacket[start:(start + 1)]

			if info_type_packet == EMPTY_PACKET:
				break

			info_type_packet_binary = Jablotron._bytes_to_binary(info_type_packet)
			info_type_int = Jablotron.binary_to_int(info_type_packet_binary[3:])

			length = Jablotron.binary_to_int(info_type_packet_binary[0:3])
			end = start + length + 1

			try:
				info_type = DeviceInfoType(info_type_int)

				if not info_type.is_unknown():
					info_packets.append(ParsedDeviceInfoPacket(info_type, info_subpacket[start:end]))

			except ValueError:
				Jablotron._log_error_with_packet(
					"Unknown device info type {}".format(info_type_int),
					packet,
				)

			start = end

		return info_packets

	@staticmethod
	def _parse_device_signal_strength_from_device_info_subpacket(packet: bytes) -> int:
		return Jablotron.bytes_to_int(packet[2:3]) * SIGNAL_STRENGTH_STEP

	@staticmethod
	def _parse_device_battery_level_from_device_info_packet(info_packet: bytes, packet: bytes) -> JablotronBatteryState | None:
		try:
			return Jablotron._parse_device_battery_level_packet(info_packet[0:1])
		except InvalidBatteryLevel:
			Jablotron._log_debug_with_packet(
				"Unknown battery level packet of device {}".format(Jablotron._parse_device_number_from_device_info_packet(info_packet)),
				packet,
			)

			return None

	@staticmethod
	def _parse_device_battery_level_packet(packet: bytes) -> JablotronBatteryState | None:
		packet_binary = Jablotron._bytes_to_binary(packet)
		battery_level_packet = Jablotron.int_to_bytes(Jablotron.binary_to_int(packet_binary[4:]))

		if battery_level_packet == BATTERY_LEVEL_NO_BATTERY:
			return None

		if battery_level_packet == BATTERY_LEVEL_NO_CHANGE_FROM_PREVIOUS_STATE:
			return None

		if battery_level_packet in BATTERY_LEVELS_TO_IGNORE:
			return None

		battery_level = Jablotron.bytes_to_int(battery_level_packet) * BATTERY_LEVEL_STEP
		if battery_level > 100:
			raise InvalidBatteryLevel

		# 2:3 empty battery
		# 3:4 problem of battery
		battery_ok = True if packet_binary[2:3] == "0" and packet_binary[3:4] == "0" else False

		return JablotronBatteryState(battery_ok, battery_level)

	@staticmethod
	def _convert_jablotron_device_state_to_state(packet: bytes, device_number: int) -> str | None:
		state = Jablotron.bytes_to_int(packet[3:4])
		device_states_offset = Jablotron._get_device_states_offset(device_number)

		on_state = device_states_offset
		on_state_2 = device_states_offset + 1
		off_state = device_states_offset + 2
		off_state_2 = device_states_offset + 3

		if state == off_state or state == off_state_2:
			return STATE_OFF

		if state == on_state or state == on_state_2:
			return STATE_ON

		return None

	@staticmethod
	def _is_impulse_device_state_packet(packet: bytes, device_number: int) -> bool:
		# The second "on" state marks one-shot events (e.g. motion) that are never followed by "off"
		return Jablotron.bytes_to_int(packet[3:4]) == Jablotron._get_device_states_offset(device_number) + 1

	@staticmethod
	def _get_device_states_offset(device_number: int) -> int:
		if device_number <= 37:
			high_device_number_offset = 0
		elif device_number <= 101:
			high_device_number_offset = -64
		elif device_number <= 165:
			high_device_number_offset = -128
		elif device_number <= 229:
			high_device_number_offset = -192
		else:
			high_device_number_offset = -256

		return ((device_number + high_device_number_offset) * 4) + 104

	@staticmethod
	def _bytes_to_binary(packet: bytes) -> str:
		dec = Jablotron.bytes_to_int(packet)
		bin_dec = bin(dec)
		binary_string = bin_dec[2:]
		return binary_string.zfill(len(packet) * 8)

	@staticmethod
	def _bytes_to_reverse_binary(packet: bytes) -> str:
		binary_string = Jablotron._bytes_to_binary(packet)
		return binary_string[::-1]

	@staticmethod
	def _get_device_id(device_number: int) -> str:
		return "device_{}".format(device_number)

	@staticmethod
	def _create_section_hass_device(section: int) -> JablotronHassDevice:
		return JablotronHassDevice(
			"section_{}".format(section),
			"Section {sectionNo}",
			"section",
			{"sectionNo": f"{section:d}"},
		)

	@staticmethod
	def _get_section_alarm_id(section: int) -> str:
		return "section_{}".format(section)

	@staticmethod
	def _get_section_alarm_name(section: int) -> str:
		return "Section {}".format(section)

	@staticmethod
	def _get_section_problem_sensor_id(section: int) -> str:
		return "section_problem_sensor_{}".format(section)

	@staticmethod
	def _get_section_fire_sensor_id(section: int) -> str:
		return "section_fire_sensor_{}".format(section)

	@staticmethod
	def _get_device_state_sensor_id(device_number: int) -> str:
		return "device_sensor_{}".format(device_number)

	def _get_device_sensor_name(self, device_number: int) -> str:
		return "{} (device {})".format(self._get_device_name(device_number), device_number)

	@staticmethod
	def _get_device_state_entity_type(device_type: DeviceType) -> EntityType | None:
		return DEVICE_TYPE_TO_ENTITY_TYPE[device_type] if Jablotron._is_device_type_with_state(device_type) else None

	@staticmethod
	def _get_device_problem_sensor_id(device_number: int) -> str:
		return "device_problem_sensor_{}".format(device_number)

	@staticmethod
	def _get_device_signal_strength_sensor_id(device_number: int) -> str:
		return "device_signal_strength_sensor_{}".format(device_number)

	@staticmethod
	def _get_device_power_supply_sensor_id(device_number: int) -> str:
		return "device_power_supply_sensor_{}".format(device_number)

	@staticmethod
	def _get_device_battery_problem_sensor_id(device_number: int) -> str:
		return "device_battery_problem_sensor_{}".format(device_number)

	@staticmethod
	def _get_device_battery_level_sensor_id(device_number: int) -> str:
		return "device_battery_level_sensor_{}".format(device_number)

	@staticmethod
	def _get_device_temperature_sensor_id(device_number: int) -> str:
		return "device_temperature_sensor_{}".format(device_number)

	@staticmethod
	def _get_device_battery_standby_voltage_sensor_id(device_number: int) -> str:
		return "battery_standby_voltage_{}".format(device_number)

	@staticmethod
	def _get_device_battery_load_voltage_sensor_id(device_number: int) -> str:
		return "battery_load_voltage_{}".format(device_number)

	@staticmethod
	def _get_central_unit_bus_voltage_sensor_id(bus_number: int) -> str:
		sensor_id = "bus_voltage_{}".format(DeviceNumber.CENTRAL_UNIT.value)

		if bus_number != 1:
			sensor_id += "_bus_{}".format(bus_number)

		return sensor_id

	@staticmethod
	def _get_central_unit_bus_voltage_sensor_name(bus_number: int) -> str:
		return "BUS {} voltage".format(bus_number)

	@staticmethod
	def _get_central_unit_bus_devices_loss_sensor_id(bus_number: int) -> str:
		sensor_id = "bus_devices_loss_{}".format(DeviceNumber.CENTRAL_UNIT.value)

		if bus_number != 1:
			sensor_id += "_bus_{}".format(bus_number)

		return sensor_id

	@staticmethod
	def _get_central_unit_bus_devices_loss_sensor_name(bus_number: int) -> str:
		return "BUS {} devices loss".format(bus_number)

	@staticmethod
	def _get_device_pulse_sensor_id(device_number: int, pulse_number: int = 0) -> str:
		if pulse_number == 0:
			return "pulses_{}".format(device_number)

		return "pulses_{}_{}".format(device_number, pulse_number)

	@staticmethod
	def _get_lan_connection_id() -> str:
		return "lan"

	@staticmethod
	def _get_lan_connection_ip_id() -> str:
		return "lan_ip"

	@staticmethod
	def _get_gsm_signal_sensor_id() -> str:
		return "gsm_signal_sensor"

	@staticmethod
	def _get_gsm_signal_strength_sensor_id() -> str:
		return "gsm_signal_strength_sensor"

	@staticmethod
	def _get_pg_output_id(pg_output_number: int) -> str:
		return "pg_output_{}".format(pg_output_number)

	@staticmethod
	def _get_pg_output_name(pg_output_number: int) -> str:
		return "PG output {}".format(pg_output_number)

	@staticmethod
	def _convert_jablotron_section_state_to_alarm_state(state: JablotronSectionState, partially_arming_mode: PartiallyArmingMode) -> AlarmControlPanelState | None:
		if state.state in (SectionPrimaryState.SERVICE, SectionPrimaryState.BLOCKED):
			return None

		if state.triggered or state.sabotage:
			return AlarmControlPanelState.TRIGGERED

		if state.pending:
			return AlarmControlPanelState.PENDING

		if state.arming:
			return AlarmControlPanelState.ARMING

		if state.state == SectionPrimaryState.ARMED_FULL:
			return AlarmControlPanelState.ARMED_AWAY

		if state.state == SectionPrimaryState.ARMED_PARTIALLY:
			return AlarmControlPanelState.ARMED_HOME if partially_arming_mode == PartiallyArmingMode.HOME_MODE else AlarmControlPanelState.ARMED_NIGHT

		return AlarmControlPanelState.DISARMED

	@staticmethod
	def _convert_jablotron_section_state_to_problem_sensor_state(state: JablotronSectionState) -> StateType:
		return STATE_ON if state.problem or state.sabotage else STATE_OFF

	@staticmethod
	def _convert_jablotron_section_state_to_fire_sensor_state(state: JablotronSectionState) -> StateType:
		return STATE_ON if state.fire else STATE_OFF

	@staticmethod
	def _parse_jablotron_section_state(section_binary: str) -> JablotronSectionState:
		return JablotronSectionState(
			SectionPrimaryState(Jablotron.binary_to_int(section_binary[5:8])),
			arming=section_binary[0:1] == "1",
			pending=section_binary[1:2] == "1",
			triggered=any(section_binary[index] == "1" for index in (3, 4, 9, 12, 13)),
			problem=section_binary[2:3] == "1",
			sabotage=section_binary[11:12] == "1",
			fire=section_binary[14:15] == "1",
		)

	@staticmethod
	def get_packets_from_packet(packet: bytes) -> List[bytes]:
		packets = []

		start = 0
		while start < len(packet):
			if packet[start:(start + 1)] == EMPTY_PACKET:
				break

			length = Jablotron.bytes_to_int(packet[(start + 1):(start + 2)])
			end = start + length + 2

			packets.append(packet[start:end])

			start = end

		return packets

	@staticmethod
	def decode_info_packet_string(packet: bytes) -> str:
		info = ""

		for i in range(3, len(packet)):
			letter = packet[i:(i + 1)]

			if letter == EMPTY_PACKET:
				break

			info += letter.decode()

		return info

	@staticmethod
	def format_packet_to_string(packet: bytes) -> str:
		return binascii.hexlify(packet).decode("ascii")

	@staticmethod
	def bytes_to_int(packet: bytes) -> int:
		return int.from_bytes(packet, byteorder="little")

	@staticmethod
	def bytes_to_float(packet: bytes) -> float:
		return round(Jablotron.bytes_to_int(packet) / 10, 1)

	@staticmethod
	def binary_to_int(binary: str) -> int:
		return int(binary, 2)

	@staticmethod
	def int_to_bytes(number: int) -> bytes:
		return number.to_bytes(1, byteorder="little")

	@staticmethod
	def create_packet(packet_type: bytes, data: bytes) -> bytes:
		return packet_type + Jablotron.int_to_bytes(len(data)) + data

	@staticmethod
	def create_packet_get_system_info(info_type: SystemInfo) -> bytes:
		return Jablotron.create_packet(PACKET_GET_SYSTEM_INFO, Jablotron.int_to_bytes(info_type.value))

	@staticmethod
	def create_packet_command(command_type: bytes, data: bytes = b"") -> bytes:
		return Jablotron.create_packet(PACKET_COMMAND, command_type + data)

	@staticmethod
	def create_packet_ui_control(control_type: bytes, data: bytes = b"") -> bytes:
		return Jablotron.create_packet(PACKET_UI_CONTROL, control_type + data)

	@staticmethod
	def create_packet_enable_device_states() -> bytes:
		return Jablotron.create_packet_command(COMMAND_ENABLE_DEVICE_STATE_PACKETS, Jablotron.int_to_bytes(TIMEOUT_FOR_DEVICE_STATE_PACKETS))

	@staticmethod
	def create_packet_device_info(device_number: int) -> bytes:
		return Jablotron.create_packet_command(COMMAND_GET_DEVICE_STATUS, Jablotron.int_to_bytes(device_number))

	@staticmethod
	def _create_packet_device_diagnostics_start(device_number: int) -> bytes:
		return Jablotron.create_packet(PACKET_DIAGNOSTICS, Jablotron.int_to_bytes(device_number) + DIAGNOSTICS_ON)

	@staticmethod
	def _create_packet_device_diagnostics_force_info(device_number: int) -> bytes:
		return Jablotron.create_packet(PACKET_DIAGNOSTICS_COMMAND, Jablotron.int_to_bytes(device_number) + DIAGNOSTICS_COMMAND_GET_INFO + b"\x00")

	@staticmethod
	def _create_packet_device_diagnostics_end(device_number: int) -> bytes:
		return Jablotron.create_packet(PACKET_DIAGNOSTICS, Jablotron.int_to_bytes(device_number) + DIAGNOSTICS_OFF)

	@staticmethod
	def create_packet_authorisation_code(code: str) -> bytes:
		validate_authorisation_code(code)
		magic_offset = 48

		if code.find("*") != -1:
			code_packet = b""

			code = code.rjust(8, "0")

			for j in range(0, len(code)):
				letter = code[j:(j + 1)]

				if letter == "*":
					continue

				code_number = magic_offset + int(letter)
				code_packet += Jablotron.int_to_bytes(code_number)

		else:
			code_packet = b"\x39\x39\x39"

			for i in range(0, 4):
				j = i + 4

				first_number = code[j:(j + 1)]
				second_number = code[i:(i + 1)]

				if first_number == "":
					code_number = magic_offset + int(second_number)
				else:
					code_number = int(f"{first_number}{second_number}", 16)

				code_packet += Jablotron.int_to_bytes(code_number)

		return Jablotron.create_packet_ui_control(UI_CONTROL_AUTHORISATION_CODE, code_packet)

	@staticmethod
	def create_packets_keepalive(code: str) -> List[bytes]:
		return [
			Jablotron.create_packet_authorisation_code(code),
			Jablotron.create_packet_enable_device_states(),
		]

	@staticmethod
	def detect_serial_port() -> str | None:
		try:
			possible_paths = os.listdir(HIDRAW_PATH)
		except OSError as ex:
			LOGGER.debug("Failed to list %s: %s", HIDRAW_PATH, ex)
			return None

		return Jablotron._check_possible_paths_for_serial_port(possible_paths)

	async def _detect_serial_port(self) -> str | None:
		return await self._hass.async_add_executor_job(self.detect_serial_port)

	@staticmethod
	def _check_possible_paths_for_serial_port(possible_paths: list[str]) -> str | None:
		for possible_path in possible_paths:
			serial_port = "/dev/{}".format(possible_path)
			if Jablotron._is_jablotron_serial_port(serial_port):
				LOGGER.debug("Detected serial port: {}".format(serial_port))
				return serial_port

		return None

	@staticmethod
	def _is_jablotron_serial_port(serial_port: str) -> bool:
		if is_tcp_serial_port(serial_port):
			return True

		device_name = os.path.basename(serial_port)
		if not device_name:
			return False

		try:
			realpath = os.path.realpath("{}/{}".format(HIDRAW_PATH, device_name))
			if "16D6:0008" not in realpath and not Jablotron._is_jablotron_hidraw_alias(serial_port):
				return False
			mode = os.stat(serial_port).st_mode
		except OSError as ex:
			LOGGER.debug("Failed to verify serial port %s: %s", serial_port, ex)
			return False

		if not stat.S_ISCHR(mode):
			LOGGER.error(
				"Serial port %s is not a character device; check for a stale regular file before reconnecting USB",
				serial_port,
			)
			return False

		return True

	@staticmethod
	def _is_jablotron_hidraw_alias(serial_port: str) -> bool:
		# The configured path may be an alias of a hidraw device whose name differs from the
		# sysfs entry, e.g. a udev symlink or a device node created in an LXC container without
		# /dev/hidrawN. Find the hidraw device with the same device number instead.
		try:
			rdev = os.stat(serial_port).st_rdev
			hidraw_names = os.listdir(HIDRAW_PATH)
		except OSError:
			return False

		device_number = "{}:{}".format(os.major(rdev), os.minor(rdev))
		for hidraw_name in hidraw_names:
			try:
				with open("{}/{}/dev".format(HIDRAW_PATH, hidraw_name)) as dev_file:
					if dev_file.read().strip() != device_number:
						continue
			except OSError:
				continue

			return "16D6:0008" in os.path.realpath("{}/{}".format(HIDRAW_PATH, hidraw_name))

		return False


class JablotronEntity(Entity):

	_attr_should_poll = False
	_attr_has_entity_name = True
	_available_in_service_mode = False

	def __init__(
		self,
		jablotron: Jablotron,
		control: JablotronControl,
	) -> None:
		self._jablotron: Jablotron = jablotron
		self._control: JablotronControl = control

		self._attr_unique_id = "{}.{}.{}".format(DOMAIN, self._control.central_unit.unique_id, self._control.id)

		self._update_device_info()
		self._update_attributes()

	def _update_device_info(self) -> None:
		if self._control.hass_device is None:
			self._attr_device_info = DeviceInfo(
				manufacturer="Jablotron",
				identifiers={(DOMAIN, self._control.central_unit.unique_id)},
			)
		else:
			self._attr_device_info = DeviceInfo(
				manufacturer="Jablotron",
				identifiers={(DOMAIN, self._control.hass_device.id)},
				name=self._control.hass_device.name,
				translation_key=self._control.hass_device.translation_key,
				translation_placeholders=self._control.hass_device.translation_placeholders,
				via_device_id=self._jablotron.central_unit_device_id(),
				model=self._control.hass_device.model,
				hw_version=self._control.hass_device.hardware_version,
				sw_version=self._control.hass_device.firmware_version,
			)

	def _update_attributes(self) -> None:
		if self._control.hass_device is not None and self._control.hass_device.battery_level is not None:
			self._attr_extra_state_attributes = {
				ATTR_BATTERY_LEVEL: self._control.hass_device.battery_level,
			}

	@property
	def control(self) -> JablotronControl:
		return self._control

	@property
	def available(self) -> bool:
		if self._jablotron.in_service_mode and not self._available_in_service_mode:
			return False

		if self._get_state() is None:
			return False

		return self._jablotron.last_update_success

	async def async_added_to_hass(self) -> None:
		self._jablotron.subscribe_hass_entity_for_updates(self._control.id, self)

	async def remove_from_hass(self) -> None:
		if self.registry_entry:
			entity_registry: EntityRegistry = async_get_entity_registry(self.hass)
			entity_registry.async_remove(self.entity_id)
		else:
			await self.async_remove(force_remove=True)

	def refresh_state(self) -> None:
		self._update_attributes()

		if self.hass.loop_thread_id == threading.get_ident():
			self.async_write_ha_state()
		else:
			self.schedule_update_ha_state()

	def update_state(self, state: StateType | AlarmControlPanelState) -> None:
		self._jablotron.entities_states[self._control.id] = state
		self.refresh_state()

	def _get_state(self) -> StateType | AlarmControlPanelState:
		return self._jablotron.entities_states.get(self._control.id)
