import { z } from 'zod';
import { order } from '../domain/order';
import { connect } from '@/infra/db';

export const checkout = [z, order, connect];
