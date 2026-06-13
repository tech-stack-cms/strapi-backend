import type { Core } from '@strapi/strapi';
import { factories } from '@strapi/strapi';

const OTP_EXPIRY_MINUTES = 10;
const MAX_ATTEMPTS = 3;
const OTP_LENGTH = 6;

const generateOtpCode = (): string => {
    return Math.floor(
        Math.pow(10, OTP_LENGTH - 1) +
        Math.random() * 9 * Math.pow(10, OTP_LENGTH - 1)
    ).toString();
};

export default factories.createCoreService('api::otp.otp', ({ strapi }: { strapi: Core.Strapi }) => ({
    async generate(identifier: string): Promise<string> {
        await strapi.db.query('api::otp.otp').updateMany({
            where: {
                identifier,
                isUsed: false,
            },
            data: {
                isUsed: true,
            },
        });

        const code = generateOtpCode();
        const expiresAt = new Date();
        expiresAt.setMinutes(expiresAt.getMinutes() + OTP_EXPIRY_MINUTES);

        await strapi.db.query('api::otp.otp').create({
            data: {
                identifier,
                code,
                expiresAt,
                isUsed: false,
                attempts: 0,
            },
        });

        return code;
    },

    async verify(identifier: string, code: string): Promise<boolean> {
        const otp = await strapi.db.query('api::otp.otp').findOne({
            where: {
                identifier,
                isUsed: false,
            },
            orderBy: { createdAt: 'desc' },
        });

        if (!otp) return false;

        if (new Date() > new Date(otp.expiresAt)) {
            await strapi.db.query('api::otp.otp').update({
                where: { id: otp.id },
                data: { isUsed: true },
            });
            return false;
        }

        if (otp.attempts >= MAX_ATTEMPTS) {
            await strapi.db.query('api::otp.otp').update({
                where: { id: otp.id },
                data: { isUsed: true },
            });
            return false;
        }

        if (otp.code !== code) {
            await strapi.db.query('api::otp.otp').update({
                where: { id: otp.id },
                data: { attempts: otp.attempts + 1 },
            });
            return false;
        }

        await strapi.db.query('api::otp.otp').update({
            where: { id: otp.id },
            data: { isUsed: true },
        });

        return true;
    },

    async cleanup(): Promise<void> {
        await strapi.db.query('api::otp.otp').deleteMany({
            where: {
                $or: [
                    { isUsed: true },
                    { expiresAt: { $lt: new Date() } },
                ],
            },
        });
    },
}));