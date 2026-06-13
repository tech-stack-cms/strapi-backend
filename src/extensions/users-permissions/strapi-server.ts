
export default (plugin) => {

    const originalAuthController = plugin.controllers.auth;

    plugin.controllers.auth = ({ strapi }) => {
        const originalController = originalAuthController({ strapi });

        return {
            ...originalController,
            async generateOtp(ctx): Promise<void> {
                const { identifier } = ctx.request.body as {
                    identifier?: string;
                };


                if (!identifier) {
                    return ctx.badRequest('Please provide an identifier.');
                }

                try {
                    const user = await strapi
                        .query('plugin::users-permissions.user')
                        .findOne({
                            where: {
                                $or: [
                                    { email: identifier },
                                    { username: identifier },
                                ],
                            },
                        });

                    if (!user) {
                        ctx.send({
                            message: 'OTP has been sent on your email or phone.',
                        });
                        return;
                    }

                    const otpService = strapi.service(
                        'api::otp.otp'
                    )

                    const code = await otpService.generate(identifier);

                    strapi.log.debug(` OTP for ${identifier}: ${code}`);

                    ctx.send({
                        message: 'If an account exists, an OTP has been sent.',
                    });

                } catch (error) {
                    strapi.log.error('OTP Generate Error:', error);
                    ctx.internalServerError('An error occurred while generating OTP.');
                }
            },
            async otpLogin(ctx) {
                const { identifier, otp } = ctx.request.body;

                if (!identifier || !otp) {
                    return ctx.badRequest('Please provide your identifier and OTP.');
                }

                try {
                    const isOtpValid = await strapi
                        .service('api::otp.otp')
                        .verify(identifier, otp);


                    if (!isOtpValid) {
                        return ctx.badRequest('The OTP provided is invalid or has expired.');
                    }

                    const user = await strapi
                        .query('plugin::users-permissions.user')
                        .findOne({
                            where: {
                                $or: [
                                    { email: identifier },
                                    { username: identifier },
                                    // { phone: identifier },
                                ],
                            },
                            populate: ['role'],
                        });

                    if (!user) {
                        return ctx.notFound('No user found with this identifier.');
                    }

                    if (user.blocked) {
                        return ctx.forbidden('This user account is blocked.');
                    }

                    const jwt = strapi.plugins['users-permissions'].services.jwt.issue({
                        id: user.id,
                    });

                    return ctx.send({
                        jwt,
                        user: {
                            id: user.id,
                            username: user.username,
                            email: user.email,
                            confirmed: user.confirmed,
                            role: user.role
                                ? {
                                    id: user.role.id,
                                    name: user.role.name,
                                    type: user.role.type,
                                }
                                : null,
                        },
                    });
                } catch (error) {
                    strapi.log.error('OTP Login Error:', error);
                    return ctx.internalServerError(
                        'An error occurred during the OTP login process.'
                    );
                }
            },
        };
    };

    plugin.routes['content-api'].routes.push({
        method: 'POST',
        path: '/auth/otp-generate',
        handler: 'auth.generateOtp',
        config: {
            auth: false,
            prefix: '',
            policies: [],
        },
    });

    plugin.routes['content-api'].routes.push({
        method: 'POST',
        path: '/auth/otp-login',
        handler: 'auth.otpLogin',
        config: {
            auth: false,
            prefix: '',
            policies: [],
        },
    });

    return plugin;
};