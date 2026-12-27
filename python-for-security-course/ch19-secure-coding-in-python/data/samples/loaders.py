"""INERT TEACHING SAMPLE for bandit-lite. Never import or run this file.

Deserialisation mistakes: every function here would trust attacker-controlled bytes.
"""
import marshal
import pickle
from pickle import loads as quick_load

import yaml


def load_session(blob):
    return pickle.loads(blob)


def load_cache(blob):
    return quick_load(blob)


def load_settings(text):
    return yaml.load(text)


def load_settings_ok(text):
    return yaml.load(text, Loader=yaml.SafeLoader)


def load_code(blob):
    return marshal.loads(blob)


def calculate(expression):
    return eval(expression)
